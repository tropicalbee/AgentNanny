from __future__ import annotations

from pathlib import Path
from unittest.mock import Mock

import pytest

from agentnanny import __version__
from agentnanny.cli import main
from agentnanny.detect.base import DenyingHoldHandler, PassThroughInspector


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_serve_wiring(workspace_tmp: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    policy = workspace_tmp / "policy.yaml"
    policy.write_text("mode: enforce\n", encoding="utf-8")
    path = workspace_tmp / "runtime.yaml"
    path.write_text(
        f"db_path: {workspace_tmp.as_posix()}/audit.db\n"
        f"policy_path: {policy.as_posix()}\n"
        "listen: {host: 127.0.0.1, port: 8989}\n"
        "tls: {cert: cert.pem, key: key.pem}\n",
        encoding="utf-8",
    )
    runner = Mock()
    monkeypatch.setattr("agentnanny.cli.uvicorn.run", runner)
    main(["serve", "--config", str(path)])
    runner.assert_called_once()
    assert runner.call_args.kwargs == {
        "host": "127.0.0.1",
        "port": 8989,
        "ssl_certfile": "cert.pem",
        "ssl_keyfile": "key.pem",
    }


def test_invalid_config_does_not_echo_secret(
    workspace_tmp: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = workspace_tmp / "invalid.yaml"
    path.write_text("unknown: FAKE-CANARY-config-error\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        main(["serve", "--config", str(path)])
    assert exc.value.code == 2
    assert "FAKE-CANARY-" not in capsys.readouterr().err


async def test_default_contract_implementations() -> None:
    from agentnanny.detect.base import ALLOW_PASSTHROUGH, CallContext

    ctx = CallContext("test", None, "1")
    inspector = PassThroughInspector()
    assert inspector.mode_for("test").value == "off"
    assert await inspector.inspect_tools_list(ctx, [{"name": "echo"}]) == {
        "echo": ALLOW_PASSTHROUGH
    }
    assert await inspector.inspect_tool_call(ctx, {}) == ALLOW_PASSTHROUGH
    assert await inspector.inspect_tool_result(ctx, {}, {}) == ALLOW_PASSTHROUGH
    assert (
        await DenyingHoldHandler().request_approval(ctx, "call", ALLOW_PASSTHROUGH, "summary")
        is False
    )
