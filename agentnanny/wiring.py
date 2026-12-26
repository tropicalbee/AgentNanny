from __future__ import annotations

from collections.abc import Sequence

from agentnanny.approval import ApprovalQueue, QueueHoldHandler
from agentnanny.audit.store import AuditStore
from agentnanny.config import RuntimeConfig
from agentnanny.detect.base import DetectionLayer, HoldHandler, Inspector
from agentnanny.detect.fingerprint import FingerprintLayer, FingerprintStore
from agentnanny.detect.judge import build_judge_layer
from agentnanny.detect.pipeline import Pipeline
from agentnanny.detect.rules import RulesLayer
from agentnanny.policy import Policy, load_policy

DEFAULT_LAYERS = ("fingerprint", "rules", "judge")


def build_pipeline(
    config: RuntimeConfig,
    store: AuditStore,
    policy: Policy,
    layers: Sequence[str] = DEFAULT_LAYERS,
) -> Pipeline:
    """Build the detection pipeline with the named layers, always in the default order.

    "judge" is skipped when judge.enabled is false. Raises JudgeConfigError when the judge
    is enabled but misconfigured, and ValueError for an unknown layer name.
    """
    unknown = set(layers) - set(DEFAULT_LAYERS)
    if unknown:
        raise ValueError("unknown detection layer: " + ", ".join(sorted(unknown)))
    built: list[DetectionLayer] = []
    if "fingerprint" in layers:
        built.append(
            FingerprintLayer(
                FingerprintStore(config.db_path),
                lambda server: policy.for_server(server).new_tools.value,
            )
        )
    if "rules" in layers:
        built.append(RulesLayer(policy))
    if "judge" in layers:
        judge = build_judge_layer(config.judge, config.db_path)
        if judge is not None:
            judge.is_low_trust = lambda server: policy.for_server(server).trust == "low"
            built.append(judge)
    return Pipeline(policy, built, store)


def build_inspector(config: RuntimeConfig, store: AuditStore) -> Inspector:
    return build_pipeline(config, store, load_policy(config.policy_path))


def build_hold_handler(config: RuntimeConfig, store: AuditStore) -> HoldHandler:
    return QueueHoldHandler(
        ApprovalQueue(config.db_path),
        FingerprintStore(config.db_path),
        config.approval_timeout_s,
    )
