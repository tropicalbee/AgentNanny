from __future__ import annotations

from agentwall.audit.store import AuditStore
from agentwall.config import RuntimeConfig
from agentwall.detect.base import DenyingHoldHandler, HoldHandler, Inspector, PassThroughInspector


def build_inspector(config: RuntimeConfig, store: AuditStore) -> Inspector:
    return PassThroughInspector()


def build_hold_handler(config: RuntimeConfig, store: AuditStore) -> HoldHandler:
    return DenyingHoldHandler()
