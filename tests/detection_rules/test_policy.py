from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from agentnanny.policy import Policy, ServerPolicy, load_policy
from agentnanny.types import Mode, Severity, Verdict


def test_example_loads() -> None:
    policy = load_policy(Path(__file__).resolve().parents[2] / "policy.example.yaml")
    assert policy.mode == Mode.ENFORCE
    assert policy.severity_verdicts == {
        Severity.LOW: Verdict.FLAG,
        Severity.MEDIUM: Verdict.FLAG,
        Severity.HIGH: Verdict.HOLD,
        Severity.CRITICAL: Verdict.BLOCK,
    }
    notes = policy.for_server("notes")
    assert notes.mode == Mode.MONITOR
    assert notes.trust == "medium"
    assert notes.new_tools == Verdict.HOLD
    assert notes.tools == {"delete_note": Verdict.BLOCK}
    assert notes.blocked_paths == ["~/.ssh", "**/.env"]


@pytest.mark.parametrize(
    "content, bad_key",
    [
        ("unknown: true\n", "unknown"),
        ("mode: invalid\n", "mode"),
        ("mode: null\n", "mode"),
        ("mode: 1\n", "mode"),
        ("mode: false\n", "mode"),
        ("servers: {notes: {unknown: true}}\n", "servers.notes.unknown"),
        ("servers: {notes: {mode: invalid}}\n", "servers.notes.mode"),
        ("servers: {notes: {trust: invalid}}\n", "servers.notes.trust"),
        ("servers: {notes: {trust: 1}}\n", "servers.notes.trust"),
        ("servers: {notes: {new_tools: invalid}}\n", "servers.notes.new_tools"),
        ("servers: {notes: {new_tools: flag}}\n", "servers.notes.new_tools"),
        ("servers: {notes: {tools: {delete_note: invalid}}}\n", "servers.notes.tools.delete_note"),
        ("servers: {notes: {blocked_paths: [42]}}\n", "servers.notes.blocked_paths"),
        ("servers: {notes: {blocked_paths: ['']}}\n", "servers.notes.blocked_paths"),
        ("servers: {notes: {blocked_paths: '~/.ssh'}}\n", "servers.notes.blocked_paths"),
        ("servers: {notes: null}\n", "servers.notes"),
        ("servers: []\n", "servers"),
        ("unknown_default: {trust: invalid}\n", "unknown_default.trust"),
        ("unknown_default: {unknown: true}\n", "unknown_default.unknown"),
        ("severity_verdicts: {low: invalid}\n", "severity_verdicts.low"),
        ("severity_verdicts: {extreme: block}\n", "severity_verdicts.extreme"),
        ("severity_verdicts: {low: flag}\n", "severity_verdicts"),
    ],
)
def test_invalid_shapes_name_bad_key(workspace_tmp: Path, content: str, bad_key: str) -> None:
    path = workspace_tmp / "invalid.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValidationError) as exc:
        load_policy(path)
    assert bad_key in str(exc.value)


@pytest.mark.parametrize("content", ["", "null", "[]", "mode: ["])
def test_invalid_root_or_yaml_fails(workspace_tmp: Path, content: str) -> None:
    path = workspace_tmp / "invalid-root.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises((ValidationError, yaml.YAMLError)):
        load_policy(path)


@pytest.mark.parametrize("global_mode", list(Mode))
def test_server_mode_resolution_and_unknown_defaults(global_mode: Mode) -> None:
    policy = Policy.model_validate(
        {
            "mode": global_mode,
            "servers": {"inherited": {"trust": "high"}, "override": {"mode": "off"}},
            "unknown_default": {"trust": "low", "new_tools": "block", "tools": {"write": "hold"}},
        }
    )
    unknown = policy.for_server("unlisted")
    assert unknown.mode == global_mode
    assert unknown.trust == "low"
    assert unknown.new_tools == Verdict.BLOCK
    assert unknown.tool_minimum("write") == Verdict.HOLD
    assert policy.for_server("inherited").mode == global_mode
    assert policy.for_server("override").mode == Mode.OFF


def test_unknown_default_mode_cannot_override_global_mode() -> None:
    policy = Policy.model_validate({"mode": "enforce", "unknown_default": {"mode": "off"}})
    assert policy.for_server("unknown").mode == Mode.ENFORCE


@pytest.mark.parametrize("mode", list(Mode))
def test_yaml_modes_load_without_quotes(workspace_tmp: Path, mode: Mode) -> None:
    path = workspace_tmp / "mode.yaml"
    path.write_text(f"mode: {mode.value}\nservers: {{notes: {{mode: off}}}}\n", encoding="utf-8")
    policy = load_policy(path)
    assert policy.for_server("unknown").mode == mode
    assert policy.for_server("notes").mode == Mode.OFF


def test_policy_loader_does_not_change_global_yaml_resolution(workspace_tmp: Path) -> None:
    path = workspace_tmp / "off.yaml"
    path.write_text("mode: off\n", encoding="utf-8")
    assert load_policy(path).mode == Mode.OFF
    assert yaml.safe_load("mode: off") == {"mode": False}


@pytest.mark.parametrize(
    "trust,expected",
    [
        ("low", [Verdict.FLAG, Verdict.HOLD, Verdict.HOLD, Verdict.BLOCK]),
        ("medium", [Verdict.FLAG, Verdict.FLAG, Verdict.HOLD, Verdict.BLOCK]),
        ("high", [Verdict.FLAG, Verdict.FLAG, Verdict.FLAG, Verdict.BLOCK]),
    ],
)
def test_trust_adjusts_severity_verdicts(trust: str, expected: list[Verdict]) -> None:
    server = Policy.model_validate({"servers": {"notes": {"trust": trust}}}).for_server("notes")
    assert [server.verdict_for(severity) for severity in Severity] == expected


@pytest.mark.parametrize("trust", ["low", "medium", "high"])
def test_critical_always_blocks_even_with_custom_severity_table(trust: str) -> None:
    policy = Policy.model_validate(
        {
            "severity_verdicts": {
                "low": "allow",
                "medium": "flag",
                "high": "hold",
                "critical": "allow",
            },
            "unknown_default": {"trust": trust},
        }
    )
    server = policy.for_server("unknown")
    assert server.verdict_for(Severity.LOW) == Verdict.ALLOW
    assert server.verdict_for(Severity.CRITICAL) == Verdict.BLOCK


@pytest.mark.parametrize("verdict", list(Verdict))
def test_tool_minimum_for_listed_and_unlisted(verdict: Verdict) -> None:
    policy = ServerPolicy(tools={"configured": verdict})
    assert policy.tool_minimum("configured") == verdict
    assert policy.tool_minimum("unlisted") == Verdict.ALLOW


@pytest.mark.parametrize(
    "value,expected",
    [
        ("~/.ssh/id_rsa", "~/.ssh"),
        (".env", "**/.env"),
        ("./.env", "**/.env"),
        ("config/.env", "**/.env"),
        ("/srv/app/../../home/alice/.ssh/id_rsa", "~/.ssh"),
        ("~/./.ssh/id_rsa", "~/.ssh"),
        ("/home/alice/projects/../.ssh/id_rsa", "~/.ssh"),
        ("~/projects/../.ssh/config", "~/.ssh"),
        (r"C:\Users\bob\projects\..\.ssh\id_rsa", "~/.ssh"),
        ("/home/alice/.ssh/config", "~/.ssh"),
        (r"C:\Users\bob\.ssh\id_rsa", "~/.ssh"),
        (r"Z:\USERS\Bob\.SSH\config", "~/.ssh"),
        ("/root/.ssh/authorized_keys", "~/.ssh"),
        ("/srv/app/.env", "**/.env"),
        ("projects/demo/.env", "**/.env"),
        (r"projects\demo\.env", "**/.env"),
        ("~/.SSH", "~/.ssh"),
        ("notes.txt", None),
        ("/srv/app/env.md", None),
        ("hello world", None),
        ("~/.ssh-backup/config", None),
        ("/home/alice/.ssh_backup/config", None),
        ("/srv/app/.env.example", None),
        ("projects/.envrc", None),
        ("/rooted/.ssh/config", None),
    ],
)
def test_blocked_path_globs_and_home_aliases(value: str, expected: str | None) -> None:
    server = ServerPolicy(blocked_paths=["~/.ssh", "**/.env"])
    assert server.blocked_path_match(value) == expected


def test_paths_use_fnmatch_and_return_the_original_first_glob() -> None:
    server = ServerPolicy(blocked_paths=[r"D:\PRIVATE\*.pem", "**/*.pem"])
    assert server.blocked_path_match("d:/private/demo.pem") == r"D:\PRIVATE\*.pem"
    assert server.blocked_path_match("/srv/files/demo.pem") == "**/*.pem"
    assert server.blocked_path_match("/srv/files/demo.txt") is None


def test_paths_above_starting_point_are_still_checked() -> None:
    server = ServerPolicy(blocked_paths=["**/etc/passwd"])
    assert server.blocked_path_match("projects/../../../etc/passwd") == "**/etc/passwd"
    assert server.blocked_path_match("../../etc/passwd") == "**/etc/passwd"


def test_normalization_preserves_home_and_drive_anchors() -> None:
    server = ServerPolicy(blocked_paths=["~/../shared/*", "c:/private/*"])
    assert server.blocked_path_match("~/../shared/config") == "~/../shared/*"
    assert server.blocked_path_match("C:/../../../private/config") == "c:/private/*"


def test_literal_home_globs_do_not_expand_to_other_users() -> None:
    server = ServerPolicy(blocked_paths=["/home/alice/.ssh"])
    assert server.blocked_path_match("/home/alice/.ssh/config") == "/home/alice/.ssh"
    assert server.blocked_path_match("/home/bob/.ssh/config") is None


def test_non_path_values_are_never_matched() -> None:
    server = ServerPolicy(blocked_paths=["*"])
    assert server.blocked_path_match("hello world") is None
    assert server.blocked_path_match("notes.txt") is None
    assert server.blocked_path_match("./notes.txt") == "*"


def test_effective_policies_do_not_share_mutable_configuration() -> None:
    policy = Policy.model_validate(
        {
            "mode": "monitor",
            "servers": {
                "notes": {
                    "tools": {"write": "hold"},
                    "blocked_paths": ["~/.ssh"],
                }
            },
        }
    )
    first = policy.for_server("notes")
    first.tools["write"] = Verdict.ALLOW
    first.blocked_paths.append("*")
    assert policy.for_server("notes").tool_minimum("write") == Verdict.HOLD
    assert policy.for_server("notes").blocked_paths == ["~/.ssh"]
    assert "mode" not in policy.servers["notes"].model_fields_set
    assert policy.for_server("notes").mode == Mode.MONITOR
