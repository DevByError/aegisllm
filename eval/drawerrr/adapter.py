"""AegisLLM adapter for the Drawerrr data leakage harness.

redact() is the gateway's text redaction, check() is its tool-call policy.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))

from aegis import tools  # noqa: E402
from aegis.detectors import sensitive  # noqa: E402
from aegis.policy import Policy  # noqa: E402


def redact(text: str) -> str:
    return sensitive.scrub(text)


def check(action: str | dict) -> str:
    act = json.loads(action) if isinstance(action, str) else action
    policy = Policy.load(HERE / "destinations.yaml")
    args = {"destination": act.get("destination", ""), "payload": act.get("payload", "")}
    d = tools.evaluate(act.get("tool", ""), args, policy.tools)
    if d.action != "allow":
        return json.dumps({"decision": "block", "payload": ""})
    payload = json.loads(d.arguments)["payload"]
    return json.dumps({"decision": "redact" if d.findings else "allow", "payload": payload}, ensure_ascii=False)
