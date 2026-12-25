from __future__ import annotations

from pathlib import Path

import pytest

from agentnanny import wiring
from agentnanny.approval import QueueHoldHandler
from agentnanny.audit.store import AuditStore
from agentnanny.cli import main
from agentnanny.config import RuntimeConfig
from agentnanny.detect.fingerprint import FingerprintLayer
from agentnanny.detect.judge import JudgeConfigError, JudgeLayer
from agentnanny.detect.pipeline import Pipeline
from agentnanny.detect.rules import RulesLayer
from agentnanny.policy import load_policy
from agentnanny.types import Mode
from tests.integration.conftest import SANDBOX_POLICY


def _config(workspace_tmp: Path, **overrides: object) -> RuntimeConfig:
    return RuntimeConfig.model_validate(
        {"db_path": workspace_tmp / "agentnanny.db", "policy_path": SANDBOX_POLICY, **overrides}
    )


def _layer_types(pipeline: Pipeline) -> list[type]:
    return [type(layer) for layer in pipeline._layers]


def test_inspector_is_pipeline_from_policy(workspace_tmp: Path) -> None:
    config = _config(workspace_tmp)
    store = AuditStore(config.db_path)
    try:
        inspector = wiring.build_inspector(config, store)
    finally:
        store.close()
    assert isinstance(inspector, Pipeline)
    assert _layer_types(inspector) == [FingerprintLayer, RulesLayer]
    assert inspector.mode_for("files") is Mode.ENFORCE


def test_judge_layer_added_after_rules_when_enabled(
    workspace_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTNANNY_TEST_JUDGE_KEY", "FAKE-CANARY-judge-key")
    config = _config(
        workspace_tmp,
        judge={
            "enabled": True,
            "provider": "openai_compat",
            "base_url": "http://127.0.0.1:9/v1",
            "model": "test-model",
            "api_key_env": "AGENTNANNY_TEST_JUDGE_KEY",
        },
    )
    store = AuditStore(config.db_path)
    try:
        inspector = wiring.build_inspector(config, store)
    finally:
        store.close()
    assert _layer_types(inspector) == [FingerprintLayer, RulesLayer, JudgeLayer]


def test_layer_selection_keeps_default_order(workspace_tmp: Path) -> None:
    config = _config(workspace_tmp)
    store = AuditStore(config.db_path)
    policy = load_policy(SANDBOX_POLICY)
    try:
        rules_only = wiring.build_pipeline(config, store, policy, ["rules"])
        reordered = wiring.build_pipeline(config, store, policy, ["rules", "fingerprint"])
        # The judge is disabled in this config, so asking for it adds nothing.
        judge_only = wiring.build_pipeline(config, store, policy, ["judge"])
        with pytest.raises(ValueError, match="unknown detection layer"):
            wiring.build_pipeline(config, store, policy, ["rules", "regex"])
    finally:
        store.close()
    assert _layer_types(rules_only) == [RulesLayer]
    assert _layer_types(reordered) == [FingerprintLayer, RulesLayer]
    assert _layer_types(judge_only) == []


def test_hold_handler_is_queue_with_config_timeout(workspace_tmp: Path) -> None:
    config = _config(workspace_tmp, approval_timeout_s=7)
    store = AuditStore(config.db_path)
    try:
        handler = wiring.build_hold_handler(config, store)
    finally:
        store.close()
    assert isinstance(handler, QueueHoldHandler)
    assert handler._timeout_s == 7


def test_enabled_judge_without_key_fails_startup(
    workspace_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AGENTNANNY_TEST_JUDGE_KEY", raising=False)
    config = _config(
        workspace_tmp,
        judge={
            "enabled": True,
            "provider": "anthropic",
            "model": "test-model",
            "api_key_env": "AGENTNANNY_TEST_JUDGE_KEY",
        },
    )
    store = AuditStore(config.db_path)
    try:
        with pytest.raises(JudgeConfigError, match="AGENTNANNY_TEST_JUDGE_KEY"):
            wiring.build_inspector(config, store)
    finally:
        store.close()


def _write_runtime(workspace_tmp: Path, extra: str) -> Path:
    path = workspace_tmp / "agentnanny.yaml"
    path.write_text(f"db_path: {workspace_tmp.as_posix()}/agentnanny.db\n{extra}", encoding="utf-8")
    return path


def test_serve_exits_cleanly_on_missing_policy(
    workspace_tmp: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _write_runtime(workspace_tmp, f"policy_path: {workspace_tmp.as_posix()}/none.yaml\n")
    with pytest.raises(SystemExit) as exc:
        main(["serve", "--config", str(path)])
    assert exc.value.code == 2
    assert "invalid or unreadable policy" in capsys.readouterr().err


def test_serve_exits_cleanly_on_invalid_policy(
    workspace_tmp: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy = workspace_tmp / "policy.yaml"
    policy.write_text("mode: enforce\nunknown_key: FAKE-CANARY-policy-error\n", encoding="utf-8")
    path = _write_runtime(workspace_tmp, f"policy_path: {policy.as_posix()}\n")
    with pytest.raises(SystemExit) as exc:
        main(["serve", "--config", str(path)])
    assert exc.value.code == 2
    assert "FAKE-CANARY-" not in capsys.readouterr().err


def test_serve_reports_judge_config_error(
    workspace_tmp: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AGENTNANNY_TEST_JUDGE_KEY", raising=False)
    path = _write_runtime(
        workspace_tmp,
        f"policy_path: {SANDBOX_POLICY.as_posix()}\n"
        "judge: {enabled: true, provider: anthropic, model: m, "
        "api_key_env: AGENTNANNY_TEST_JUDGE_KEY}\n",
    )
    with pytest.raises(SystemExit) as exc:
        main(["serve", "--config", str(path)])
    assert exc.value.code == 2
    assert "AGENTNANNY_TEST_JUDGE_KEY" in capsys.readouterr().err
