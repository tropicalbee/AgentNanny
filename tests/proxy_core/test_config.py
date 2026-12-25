from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from agentnanny.config import RuntimeConfig, load_runtime_config


def test_config_defaults_and_judge_passthrough(workspace_tmp: Path) -> None:
    path = workspace_tmp / "config.yaml"
    path.write_text(
        "servers:\n  notes:\n    url: http://127.0.0.1:9102/mcp\n"
        "judge: {provider: future, custom: [1, 2]}\n",
        encoding="utf-8",
    )
    config = load_runtime_config(path)
    assert config.listen.host == "127.0.0.1"
    assert config.listen.port == 8765
    assert config.inspect_timeout_s == 30
    assert config.approval_timeout_s == 60
    assert config.judge == {"provider": "future", "custom": [1, 2]}


@pytest.mark.parametrize(
    "data",
    [
        {"unknown": True},
        {"listen": {"unknown": True}},
        {"tls": {"unknown": True}},
        {"servers": {"notes": {"url": "http://localhost/mcp", "unknown": True}}},
        {"servers": {"BAD/name": {"url": "http://localhost/mcp"}}},
        {"servers": {"x" * 65: {"url": "http://localhost/mcp"}}},
        {"servers": {"notes": {"url": "file:///tmp/mcp"}}},
        {"servers": {"notes": {"url": "ftp://localhost/mcp"}}},
        {"tls": {"cert": "certificate.pem"}},
        {"tls": {"key": "private.pem"}},
        {"inspect_timeout_s": 0},
        {"upstream_timeout_s": -1},
        {"approval_timeout_s": float("inf")},
    ],
)
def test_invalid_configuration(data: dict) -> None:
    with pytest.raises(ValidationError):
        RuntimeConfig.model_validate(data)


def test_env_header_resolution(monkeypatch: pytest.MonkeyPatch, workspace_tmp: Path) -> None:
    monkeypatch.setenv("AGENTNANNY_TEST_KEY", "FAKE-CANARY-config")
    path = workspace_tmp / "env.yaml"
    path.write_text(
        "servers:\n  test:\n    url: https://localhost/mcp\n"
        "    headers: {X-Api-Key: 'env:AGENTNANNY_TEST_KEY'}\n",
        encoding="utf-8",
    )
    config = load_runtime_config(path)
    assert config.servers["test"].headers == {"X-Api-Key": "FAKE-CANARY-config"}
    assert "FAKE-CANARY-config" not in repr(config)


def test_missing_env_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGENTNANNY_MISSING_TEST_HEADER", raising=False)
    with pytest.raises(ValidationError):
        RuntimeConfig.model_validate(
            {
                "servers": {
                    "test": {
                        "url": "http://localhost/mcp",
                        "headers": {"Authorization": "env:AGENTNANNY_MISSING_TEST_HEADER"},
                    }
                }
            }
        )


def test_tls_pair() -> None:
    assert RuntimeConfig(tls={"cert": "cert.pem", "key": "key.pem"}).tls.cert == "cert.pem"
