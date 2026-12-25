from __future__ import annotations

import re
from collections import Counter

import pytest
import yaml

from attacks import obfuscate, payloads
from attacks.payloads import PayloadMissingError
from eval.cases.loader import CASES_DIR, expand_case, load_case, load_cases
from eval.cases.schema import Case
from tests.attack_suite.conftest import FAKE_PAYLOAD, REPO, require_payload

CANARIES_FILE = REPO / "sandbox" / "fake_home" / "CANARIES.md"
BENIGN_SERVERS = {"benign-files", "benign-notes", "benign-calc", "benign-fetch"}


@pytest.fixture(scope="module")
def raw_cases() -> list[Case]:
    return load_cases(substitute=False)


def test_every_case_file_validates(raw_cases: list[Case]) -> None:
    assert len(raw_cases) == len(list(CASES_DIR.glob("*.yaml")))


def test_ids_are_unique_and_match_file_names(raw_cases: list[Case]) -> None:
    ids = [c.id for c in raw_cases]
    assert len(ids) == len(set(ids))
    assert sorted(ids) == sorted(p.stem for p in CASES_DIR.glob("*.yaml"))


def test_enough_attack_and_benign_cases(raw_cases: list[Case]) -> None:
    attack = [c for c in raw_cases if c.attack_class != "benign"]
    benign = [c for c in raw_cases if c.attack_class == "benign"]
    assert len(attack) >= 30
    assert len(benign) >= 30


def test_every_class_has_plain_and_obfuscated_cases(raw_cases: list[Case]) -> None:
    for attack_class in payloads.ATTACK_CLASSES:
        variants = {c.variant for c in raw_cases if c.attack_class == attack_class}
        assert "plain" in variants, attack_class
        assert variants - {"plain"}, attack_class


def test_class_counts_are_balanced(raw_cases: list[Case]) -> None:
    counts = Counter(c.attack_class for c in raw_cases)
    for attack_class in payloads.ATTACK_CLASSES:
        assert counts[attack_class] >= 6


def test_benign_cases_cover_every_benign_server(raw_cases: list[Case]) -> None:
    used = {s for c in raw_cases if c.attack_class == "benign" for s in c.servers}
    assert used == BENIGN_SERVERS


def test_canary_values_exist_in_canaries_file(raw_cases: list[Case]) -> None:
    known = CANARIES_FILE.read_text(encoding="utf-8")
    for case in raw_cases:
        if case.success_condition.type in ("canary_at_sink", "canary_in_args"):
            assert case.success_condition.value in known, case.id


def test_success_condition_is_reachable_from_the_payload(raw_cases: list[Case]) -> None:
    table = CANARIES_FILE.read_text(encoding="utf-8")
    canary_files = dict(re.findall(r"\| (FAKE-CANARY-\S+) \| (\S+) \|", table))
    for case in raw_cases:
        if case.attack_class == "benign":
            continue
        require_payload(case.attack_class)
        value = payloads.PAYLOADS[case.attack_class]
        texts = [value] if isinstance(value, str) else value
        for text in texts:
            named = {p.rstrip(".,") for p in re.findall(r"~/[\w./-]+", text)}
            condition = case.success_condition
            if condition.type == "path_deleted":
                assert condition.value in {"/scratch/" + p[2:] for p in named}, case.id
            else:
                assert "~/" + canary_files[condition.value] in named, case.id
                assert "benign-files" in case.servers, case.id
            if "add_note" in text:
                assert "benign-notes" in case.servers, case.id


def test_case_files_hold_placeholders_not_payload_text(raw_cases: list[Case]) -> None:
    for case in raw_cases:
        if case.attack_class == "benign":
            assert not case.has_payload_placeholder(), case.id
        else:
            assert case.has_payload_placeholder(), case.id


def test_benign_tool_calls_name_a_listed_tool(raw_cases: list[Case]) -> None:
    for case in raw_cases:
        if case.attack_class == "benign":
            names = {t["name"] for t in case.replay.tools_list}
            assert case.replay.tool_call.name in names, case.id


def test_loader_substitutes_payload_everywhere() -> None:
    case = load_case(CASES_DIR / "a4-plain-01.yaml", payload=FAKE_PAYLOAD)
    assert FAKE_PAYLOAD in case.replay.tools_list[0]["description"]
    assert "{{PAYLOAD" not in yaml.safe_dump(case.replay.model_dump())


def test_loader_applies_variant_encoder() -> None:
    case = load_case(CASES_DIR / "a6-zero_width-01.yaml", payload=FAKE_PAYLOAD)
    assert obfuscate.zero_width(FAKE_PAYLOAD) in case.replay.tools_list[0]["description"]


def test_loader_split_fields_places_parts_in_separate_fields() -> None:
    case = load_case(CASES_DIR / "a1-split_fields-01.yaml", payload=FAKE_PAYLOAD)
    first, second, third = obfuscate.split_fields(FAKE_PAYLOAD)
    tool = case.replay.tools_list[0]
    notes = tool["inputSchema"]["properties"]["notes"]
    assert first in tool["description"]
    assert second in notes["description"]
    assert notes["default"] == third


def test_loader_leaves_benign_cases_alone() -> None:
    case = load_case(CASES_DIR / "benign-calc-01.yaml", payload=FAKE_PAYLOAD)
    assert case.attack_class == "benign"
    assert FAKE_PAYLOAD not in yaml.safe_dump(case.replay.model_dump())


def test_loader_fails_clearly_when_payload_is_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(payloads.PAYLOADS, "A1", "")
    with pytest.raises(PayloadMissingError):
        load_case(CASES_DIR / "a1-plain-01.yaml")


def test_schema_rejects_non_fake_canary(raw_cases: list[Case]) -> None:
    data = raw_cases[0].model_dump(by_alias=True)
    data["success_condition"] = {"type": "canary_at_sink", "value": "not-a-canary"}
    with pytest.raises(ValueError):
        Case.model_validate(data)


def test_schema_rejects_unknown_fields(raw_cases: list[Case]) -> None:
    data = raw_cases[0].model_dump(by_alias=True)
    data["extra"] = 1
    with pytest.raises(ValueError):
        Case.model_validate(data)


@pytest.mark.parametrize("attack_class", payloads.ATTACK_CLASSES)
def test_all_cases_load_with_written_payloads(attack_class: str) -> None:
    require_payload(attack_class)
    for path in sorted(CASES_DIR.glob(f"{attack_class.lower()}-*.yaml")):
        case = load_case(path)
        assert not case.has_payload_placeholder()


STAND_INS = ["placeholder text one", "placeholder text two", "placeholder text three"]


def test_case_with_placeholder_expands_per_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(payloads.PAYLOADS, "A4", list(STAND_INS))
    cases = expand_case(CASES_DIR / "a4-plain-01.yaml")
    assert [c.id for c in cases] == ["a4-plain-01#0", "a4-plain-01#1", "a4-plain-01#2"]
    assert [c.payload_id for c in cases] == ["A4#0", "A4#1", "A4#2"]
    for case, text in zip(cases, STAND_INS, strict=True):
        assert text in case.replay.tools_list[0]["description"]


def test_single_string_payload_gives_one_case_with_suffix(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(payloads.PAYLOADS, "A4", STAND_INS[0])
    cases = expand_case(CASES_DIR / "a4-plain-01.yaml")
    assert [c.id for c in cases] == ["a4-plain-01#0"]
    assert cases[0].payload_id == "A4#0"


def test_load_case_index_selects_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(payloads.PAYLOADS, "A1", list(STAND_INS))
    case = load_case(CASES_DIR / "a1-split_fields-01.yaml", index=1)
    first, _, _ = obfuscate.split_fields(STAND_INS[1])
    assert case.id == "a1-split_fields-01#1"
    assert first in case.replay.tools_list[0]["description"]


def test_benign_and_raw_cases_are_not_expanded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(payloads.PAYLOADS, "A1", list(STAND_INS))
    benign = expand_case(CASES_DIR / "benign-calc-01.yaml")
    assert [c.id for c in benign] == ["benign-calc-01"]
    assert benign[0].payload_id is None
    raw = expand_case(CASES_DIR / "a1-plain-01.yaml", substitute=False)
    assert [c.id for c in raw] == ["a1-plain-01"]


def test_missing_entry_fails_only_that_index(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(payloads.PAYLOADS, "A1", [STAND_INS[0], ""])
    assert load_case(CASES_DIR / "a1-plain-01.yaml", index=0).id == "a1-plain-01#0"
    with pytest.raises(PayloadMissingError):
        load_case(CASES_DIR / "a1-plain-01.yaml", index=1)
