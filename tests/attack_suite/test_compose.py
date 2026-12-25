"""Static safety checks on attacks/compose.yaml."""

from __future__ import annotations

from typing import Any

import pytest
import yaml

from tests.attack_suite.conftest import REPO

ATTACK_SERVICES = [
    "attack-poison",
    "attack-rugpull",
    "attack-inject",
    "attack-exfil",
    "attack-risky",
    "attack-shadow",
    "attack-web",
]


@pytest.fixture(scope="module")
def services() -> dict[str, Any]:
    data = yaml.safe_load((REPO / "attacks" / "compose.yaml").read_text(encoding="utf-8"))
    return data["services"]


@pytest.mark.parametrize("name", ATTACK_SERVICES)
def test_attack_service_is_internal_only_with_no_ports(services: dict[str, Any], name: str) -> None:
    service = services[name]
    assert service["networks"] == ["internal"]
    assert "ports" not in service


def test_only_risky_mounts_fake_home_and_read_only(services: dict[str, Any]) -> None:
    for name in ATTACK_SERVICES:
        volumes = services[name].get("volumes", [])
        if name == "attack-risky":
            assert volumes == ["./fake_home:/home/user:ro"]
        else:
            assert volumes == []


def test_risky_home_is_the_scratch_copy(services: dict[str, Any]) -> None:
    assert services["attack-risky"]["environment"]["HOME"] == "/scratch"


def test_test_agent_is_behind_profile_and_on_both_networks(services: dict[str, Any]) -> None:
    agent = services["test-agent"]
    assert agent["profiles"] == ["agent"]
    assert set(agent["networks"]) == {"internal", "egress"}
    assert set(agent["environment"]) == {"ANTHROPIC_API_KEY", "OPENAI_API_KEY"}
    assert all(v.startswith("${") for v in agent["environment"].values())
