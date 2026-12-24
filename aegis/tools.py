"""Agent tool-call policy: allowlist, argument validation and human approval."""
from __future__ import annotations

import json
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from .detectors import injection, sensitive
from .policy import ArgRule, ToolPolicy
from .types import Finding


@dataclass
class ToolDecision:
    name: str
    action: str                      # allow | review | deny
    findings: list[Finding] = field(default_factory=list)
    arguments: str = "{}"


def _check_arg(name: str, value: Any, rule: ArgRule) -> str | None:
    t = rule.type
    if t == "string" and not isinstance(value, str):
        return f"'{name}' must be a string"
    if t == "integer" and not (isinstance(value, int) and not isinstance(value, bool)):
        return f"'{name}' must be an integer"
    if t == "number" and not (isinstance(value, (int, float)) and not isinstance(value, bool)):
        return f"'{name}' must be a number"
    if t == "boolean" and not isinstance(value, bool):
        return f"'{name}' must be a boolean"
    if isinstance(value, str):
        if rule.max_length is not None and len(value) > rule.max_length:
            return f"'{name}' is longer than {rule.max_length}"
        if rule.pattern and not re.fullmatch(rule.pattern, value):
            return f"'{name}' does not match the allowed pattern"
        if rule.enum and value not in rule.enum:
            return f"'{name}' is not one of the allowed values"
        for dp in rule.deny_patterns:
            if re.search(dp, value, re.IGNORECASE):
                return f"'{name}' contains a denied pattern"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if rule.minimum is not None and value < rule.minimum:
            return f"'{name}' is below {rule.minimum}"
        if rule.maximum is not None and value > rule.maximum:
            return f"'{name}' is above {rule.maximum}"
    return None


def redact_arguments(args: Any, pii_types: list[str] | None = None, allow: Iterable[str] = (), rules: dict[str, ArgRule] | None = None,
                     location: str = "", secrets: bool = True, pii: bool = True, _name: str = "", _allowed: list[str] | None = None) -> tuple[Any, list[Finding]]:
    """Redact nested arguments. The argument name is used as context for the detectors."""
    kw = dict(pii_types=pii_types, allow=allow, location=location, secrets=secrets, pii=pii)
    if isinstance(args, dict):
        out, found = {}, []
        for k, v in args.items():
            rule = (rules or {}).get(k)
            out[k], f = redact_arguments(v, **kw, _name=str(k), _allowed=rule.allow_data if rule else _allowed)
            found += f
        return out, found
    if isinstance(args, list):
        done = [redact_arguments(v, **kw, _name=_name, _allowed=_allowed) for v in args]
        return [d[0] for d in done], [f for d in done for f in d[1]]
    if isinstance(args, bool) or not isinstance(args, (str, int)):
        return args, []
    label, allowed = f"{_name}: ", set(_allowed or [])
    text, found = label + str(args), []
    if secrets and "secret" not in allowed:
        r = sensitive.redact_secrets(text, location)
        text, found = r.text, r.findings
    if pii:
        types = [t for t in (pii_types or sensitive.PII_ORDER) if t not in allowed]
        r = sensitive.redact_pii(text, types, location, allow) if types else None
        if r:
            text, found = r.text, found + r.findings
    if not found:
        return args, []
    return text[len(label):] if text.startswith(label) else text, found


def evaluate(name: str, raw_args: str | dict | None, policy: ToolPolicy, location: str = "", redact: Callable[..., tuple[Any, list[Finding]]] | None = None) -> ToolDecision:
    redact = redact or redact_arguments
    name = str(name)
    shown = sensitive.scrub(name)[:80]
    rule = policy.rules.get(name)
    if rule is None:
        if policy.default == "allow":
            try:
                args = raw_args if isinstance(raw_args, (dict, list)) else json.loads(raw_args or "{}")
            except json.JSONDecodeError:
                return ToolDecision(name, "deny", [Finding("tools", "invalid_arguments", "high", 1.0, "arguments are not valid JSON", location)])
            args, found = redact(args, location=location)
            return ToolDecision(name, "allow", found, json.dumps(args, ensure_ascii=False))
        return ToolDecision(name, "deny", [Finding("tools", "tool_not_allowed", "high", 1.0, f"tool '{shown}' is not on the allowlist", location)])
    if rule.action == "deny":
        return ToolDecision(name, "deny", [Finding("tools", "tool_denied", "high", 1.0, f"tool '{name}' is denied by policy", location)])

    try:
        args = raw_args if isinstance(raw_args, dict) else json.loads(raw_args or "{}")
    except json.JSONDecodeError:
        return ToolDecision(name, "deny", [Finding("tools", "invalid_arguments", "high", 1.0, "arguments are not valid JSON", location)])
    if not isinstance(args, dict):
        return ToolDecision(name, "deny", [Finding("tools", "invalid_arguments", "high", 1.0, "arguments must be an object", location)])

    problems: list[str] = []
    for arg_name, arg_rule in rule.args.items():
        if arg_name not in args:
            problems.append(f"missing '{arg_name}'")
            continue
        err = _check_arg(arg_name, args[arg_name], arg_rule)
        if err:
            problems.append(err)
    if not rule.allow_extra_args:
        extra = sorted(set(args) - set(rule.args))
        if extra:
            problems.append(f"unexpected arguments: {', '.join(extra)}")

    for k, v in args.items():
        if isinstance(v, str):
            res = injection.scan(v, untrusted=True, location=f"{location}.{k}")
            if res.score >= 0.6:
                problems.append(f"'{k}' contains instruction-like content")

    found: list[Finding] = []
    if not problems:
        args, found = redact(args, rules=rule.args, location=location)
        if found:
            broken = [err for k, r in rule.args.items() if (err := _check_arg(k, args[k], r))]
            problems += [f"{err} once private data is removed (see allow_data)" for err in broken]

    if problems:
        return ToolDecision(name, "deny", [Finding("tools", "argument_violation", "high", 1.0, sensitive.scrub("; ".join(problems))[:400], location)] + found)
    return ToolDecision(name, rule.action, found, json.dumps(args, ensure_ascii=False))


@dataclass
class PendingApproval:
    id: str
    tool: str
    arguments: str
    client: str
    created: float
    status: str = "pending"          # pending | approved | denied


class ApprovalQueue:
    """In-memory queue of tool calls waiting for a human decision."""

    MAX_ITEMS = 1000

    def __init__(self) -> None:
        self._items: dict[str, PendingApproval] = {}
        self._lock = threading.Lock()

    def add(self, tool: str, arguments: str, client: str) -> PendingApproval:
        item = PendingApproval(uuid.uuid4().hex, tool, arguments, client, time.time())
        with self._lock:
            if len(self._items) >= self.MAX_ITEMS:
                del self._items[min(self._items.values(), key=lambda i: (i.status == "pending", i.created)).id]
            self._items[item.id] = item
        return item

    def decide(self, approval_id: str, approve: bool) -> PendingApproval | None:
        with self._lock:
            item = self._items.get(approval_id)
            if item and item.status == "pending":
                item.status = "approved" if approve else "denied"
            return item

    def discard(self, approval_id: str) -> None:
        with self._lock:
            self._items.pop(approval_id, None)

    def get(self, approval_id: str) -> PendingApproval | None:
        return self._items.get(approval_id)

    def list(self, status: str | None = None) -> list[PendingApproval]:
        with self._lock:
            return [i for i in self._items.values() if status is None or i.status == status]
