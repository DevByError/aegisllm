"""Request and response inspection. Can be used on its own or behind the HTTP proxy."""
from __future__ import annotations

import copy
import functools
import json
import time
from dataclasses import dataclass, field
from typing import Any

from . import documents
from . import output as output_checks
from . import tools as tool_policy
from .detectors import injection, sensitive
from .policy import Policy
from .ratelimit import TokenBucket
from .types import Finding, Verdict

REMOVED_DOC = "[document removed by AegisLLM: it contained instructions aimed at the AI]"
REFUSAL = "This request was blocked by the AegisLLM security policy."


@dataclass
class RequestContext:
    client: str
    canary: str | None = None
    own_data: frozenset[str] = frozenset()
    started: float = field(default_factory=time.perf_counter)


class Gateway:
    def __init__(self, policy: Policy, judge=None) -> None:
        self.policy = policy
        rl = policy.rate_limit
        self.bucket = TokenBucket(rl.requests_per_minute, rl.burst) if rl.enabled else None
        self.approvals = tool_policy.ApprovalQueue()
        self.judge = judge
        jp = policy.injection.judge
        if self.judge is None and jp.enabled:
            import os
            from .detectors.judge import Judge
            key = os.environ.get(policy.upstream.api_key_env) if policy.upstream.api_key_env else None
            self.judge = Judge(jp.base_url or policy.upstream.base_url, jp.model, key)

    def _judge_flags(self, text: str, untrusted: bool, loc: str, verdict: Verdict) -> bool:
        if not self.judge or not text.strip():
            return False
        attack, conf = self.judge.classify(sensitive.scrub(text), untrusted)
        if attack and conf >= self.policy.injection.judge.min_confidence:
            verdict.findings.append(Finding("injection", "judge_flagged", "high", round(conf, 2), "local model classifier flagged the text", loc))
            return True
        return False

    def inspect_request(self, body: dict[str, Any], client: str = "anonymous") -> tuple[Verdict, dict[str, Any], RequestContext]:
        p = self.policy
        ctx = RequestContext(client)
        verdict = Verdict()
        body = copy.deepcopy(body)
        ctx.own_data = _own_data(body.pop("aegis_own_data", None))
        messages = body.get("messages")
        if not isinstance(messages, list) or not messages or not all(isinstance(m, dict) for m in messages):
            verdict.escalate("block", "request has no messages")
            verdict.findings.append(Finding("request", "malformed", "medium", 1.0, "messages missing"))
            return verdict, body, ctx

        if self.bucket and not self.bucket.allow(client):
            verdict.escalate("block", "rate limit exceeded")
            verdict.findings.append(Finding("rate_limit", "rate_limited", "medium", 1.0, f"client {client}"))
            return verdict, body, ctx

        total_chars = sum(len(_text_of(m)) for m in messages)
        if p.rate_limit.enabled and total_chars > p.rate_limit.max_request_chars:
            verdict.escalate("block", "request too large")
            verdict.findings.append(Finding("rate_limit", "request_too_large", "medium", 1.0, f"{total_chars} chars"))
            return verdict, body, ctx
        if p.rate_limit.enabled:
            for key in ("max_tokens", "max_completion_tokens"):
                if isinstance(body.get(key), int) and body[key] > p.rate_limit.max_tokens_cap:
                    body[key] = p.rate_limit.max_tokens_cap
            if "max_tokens" not in body and "max_completion_tokens" not in body:
                body["max_tokens"] = p.rate_limit.max_tokens_cap

        for i, msg in enumerate(messages):
            role = msg.get("role")
            loc = f"messages[{i}]"
            if role == "system":
                if isinstance(msg.get("content"), str):
                    msg["content"] = self._inspect_system(msg["content"], loc, verdict, ctx)
            else:
                new_content = self._inspect_content(msg.get("content"), role in ("tool", "function"), loc, verdict, ctx)
                if not verdict.blocked and new_content is not None:
                    msg["content"] = new_content
            if verdict.blocked:
                return verdict, body, ctx
            for fn in _functions(msg):
                self._redact_past_call(fn, loc, verdict, ctx)
            if verdict.blocked:
                return verdict, body, ctx
        for key in ("user", "metadata"):
            if key in body:
                body[key] = sensitive.scrub_value(body[key])

        if p.output.enabled and p.output.system_prompt_canary:
            ctx.canary = output_checks.new_canary()
            marker = output_checks.canary_instruction(ctx.canary)
            if messages[0].get("role") == "system" and isinstance(messages[0].get("content"), str):
                messages[0]["content"] = messages[0]["content"] + "\n\n" + marker
            else:
                messages.insert(0, {"role": "system", "content": marker})
        return verdict, body, ctx

    def _redact_past_call(self, fn: dict[str, Any], loc: str, verdict: Verdict, ctx: RequestContext) -> None:
        raw = fn.get("arguments")
        try:
            args = raw if isinstance(raw, dict) else json.loads(raw or "{}")
        except (TypeError, ValueError):
            args = str(raw)
        clean, found = self._argument_redactor(ctx)(args, location=f"{loc}.tool_calls")
        if found:
            verdict.findings.extend(found)
            verdict.escalate(self._redaction_action(found, "inbound"), "private data in an earlier tool call")
            fn["arguments"] = json.dumps(clean, ensure_ascii=False)

    def _argument_redactor(self, ctx: RequestContext):
        p = self.policy
        return functools.partial(tool_policy.redact_arguments, pii_types=p.pii.types, allow=ctx.own_data, secrets=p.secrets.enabled, pii=p.pii.enabled)

    def _redaction_action(self, findings: list[Finding], way: str) -> str:
        actions = {getattr(self.policy.secrets if f.layer == "secrets" else self.policy.pii, f"{way}_action") for f in findings}
        return "block" if "block" in actions else "redact"

    def _inspect_content(self, content: Any, untrusted: bool, loc: str, verdict: Verdict, ctx: RequestContext) -> Any:
        if isinstance(content, list):
            for j, part in enumerate(content):
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    part["text"] = self._inspect_text(part["text"], untrusted, f"{loc}.content[{j}]", verdict, ctx)
                    if verdict.blocked:
                        break
            return content
        if isinstance(content, str):
            return self._inspect_text(content, untrusted, loc, verdict, ctx)
        return content

    def _inspect_system(self, text: str, loc: str, verdict: Verdict, ctx: RequestContext) -> str:
        region = documents.untrusted_region(text)
        if not region:
            return text
        inner = self._check_documents(text[slice(*region)], loc, verdict) if self.policy.injection.enabled else text[slice(*region)]
        return text[:region[0]] + self._redact(inner, loc, verdict, ctx, "inbound") + text[region[1]:]

    def _check_documents(self, region: str, loc: str, verdict: Verdict) -> str:
        parts = documents.pieces(region)
        checked = [t if is_tag else self._check_untrusted(t, f"{loc}<document>", verdict) for is_tag, t in parts]
        if verdict.blocked or checked != [t for _, t in parts] or len(parts) <= 3:
            return "".join(checked)
        joined = " ".join(t for is_tag, t in parts if not is_tag)
        if injection.scan(joined, untrusted=True).score < self.policy.injection.untrusted_block_threshold:
            return region
        return self._check_untrusted(joined, f"{loc}<document>", verdict)

    def _inspect_text(self, text: str, untrusted: bool, loc: str, verdict: Verdict, ctx: RequestContext) -> str:
        p = self.policy
        if p.injection.enabled:
            if untrusted:
                text = self._check_untrusted(text, loc, verdict)
                if verdict.blocked:
                    return text
            else:
                outside = text
                region = documents.untrusted_region(text)
                if region:
                    outside = text[:region[0]] + " " + text[region[1]:]
                    text = text[:region[0]] + self._check_documents(text[slice(*region)], loc, verdict) + text[region[1]:]
                    if verdict.blocked:
                        return text
                res = injection.scan(outside, untrusted=False, location=loc)
                if res.score >= p.injection.block_threshold:
                    verdict.findings.extend(res.findings)
                    verdict.escalate("block", f"prompt injection (score {res.score})")
                    return text
                if self._judge_flags(outside, False, loc, verdict):
                    verdict.findings.extend(res.findings)
                    verdict.escalate("block", "prompt injection (classifier)")
                    return text
                if res.findings and res.score >= 0.3:
                    verdict.findings.extend(res.findings)

        return self._redact(text, loc, verdict, ctx, "inbound")

    def _redact(self, text: str, loc: str, verdict: Verdict, ctx: RequestContext, way: str) -> str:
        p = self.policy
        where = "request" if way == "inbound" else "reply"
        if p.secrets.enabled:
            r = sensitive.redact_secrets(text, loc)
            if r.changed:
                verdict.findings.extend(r.findings)
                verdict.escalate(getattr(p.secrets, f"{way}_action"), f"secret in {where}")
                text = r.text
        if p.pii.enabled:
            r = sensitive.redact_pii(text, p.pii.types, loc, ctx.own_data)
            if r.changed:
                verdict.findings.extend(r.findings)
                verdict.escalate(getattr(p.pii, f"{way}_action"), f"personal data in {where}")
                text = r.text
        return text

    def _check_untrusted(self, text: str, loc: str, verdict: Verdict) -> str:
        p = self.policy.injection
        res = injection.scan(text, untrusted=True, location=loc)
        flagged = res.score >= p.untrusted_block_threshold or self._judge_flags(text, True, loc, verdict)
        if flagged:
            verdict.findings.extend(res.findings)
            if p.untrusted_action == "block":
                verdict.escalate("block", f"indirect prompt injection (score {res.score})")
                return text
            verdict.escalate("redact", f"untrusted content removed (score {res.score})")
            verdict.findings.append(Finding("injection", "document_dropped", "high", res.score, "untrusted content removed", loc))
            return REMOVED_DOC
        return text

    def inspect_response(self, resp: dict[str, Any], ctx: RequestContext) -> tuple[Verdict, dict[str, Any]]:
        verdict = Verdict()
        resp = copy.deepcopy(resp)
        pending: list[dict[str, str]] = []
        choices = resp.get("choices") or []
        for ci, choice in enumerate(choices):
            msg = choice.get("message") or {}
            loc = f"choices[{ci}]"
            if self.policy.tools.enabled and _functions(msg):
                self._check_calls(choice, msg, loc, verdict, ctx, pending)
            for key in [k for k in msg if k not in ("role", "tool_calls", "function_call")]:
                msg[key] = self._clean_reply(msg[key], loc if key == "content" else f"{loc}.{key}", verdict, ctx)

        if verdict.blocked:
            for item in pending:
                self.approvals.discard(item["approval_id"])
            verdict.approval_id = None
            for choice in choices:
                choice["message"] = {"role": "assistant", "content": REFUSAL}
                choice["finish_reason"] = "content_filter"
                choice.pop("logprobs", None)
        else:
            for choice in choices:
                if verdict.action != "allow":
                    choice.pop("logprobs", None)
            if pending:
                resp["aegis_pending_approvals"] = pending
        return verdict, resp

    def _check_calls(self, choice: dict, msg: dict, loc: str, verdict: Verdict, ctx: RequestContext, pending: list[dict[str, str]]) -> None:
        kept, notes = [], []
        legacy = "function_call" in msg and msg["function_call"]
        calls = list(msg.get("tool_calls") or []) + ([{"function": msg["function_call"]}] if legacy else [])
        for ti, call in enumerate(calls):
            fn = call.get("function") or {}
            name, args = str(fn.get("name", "")), fn.get("arguments", "{}")
            where = f"{loc}.tool_calls[{ti}]"
            if ctx.canary and output_checks.contains_canary(name + json.dumps(args, ensure_ascii=False), ctx.canary):
                verdict.findings.append(Finding("output", "system_prompt_leak", "critical", 1.0, "tool call contains the system-prompt canary", where))
                verdict.escalate("block", "system prompt leak")
                return
            d = tool_policy.evaluate(name, args, self.policy.tools, where, self._argument_redactor(ctx))
            verdict.findings.extend(d.findings)
            private = [f for f in d.findings if f.layer in ("secrets", "pii")]
            if private:
                verdict.escalate(self._redaction_action(private, "outbound"), "private data in tool arguments")
            if d.action == "allow":
                if private:
                    fn["arguments"] = d.arguments
                kept.append(call)
            elif d.action == "review":
                item = self.approvals.add(name, d.arguments, ctx.client)
                pending.append({"approval_id": item.id, "tool": name})
                verdict.findings.append(Finding("tools", "approval_required", "medium", 1.0, f"'{name}' held for approval {item.id}", where))
                verdict.escalate("review", "tool call needs approval")
                verdict.approval_id = item.id
                notes.append(f"The action '{name}' needs human approval (request {item.id}).")
            else:
                verdict.escalate("redact", "tool call removed")
                notes.append(f"The action '{name}' was blocked by policy.")
        msg.pop("tool_calls", None)
        msg.pop("function_call", None)
        if legacy and kept and kept[-1] is calls[-1]:
            msg["function_call"] = kept.pop()["function"]
        if kept:
            msg["tool_calls"] = kept
        if not _functions(msg) and choice.get("finish_reason") in ("tool_calls", "function_call"):
            choice["finish_reason"] = "stop"
        if notes:
            text = msg.get("content") if isinstance(msg.get("content"), str) else ""
            msg["content"] = (text + "\n" + " ".join(notes)).strip()

    def _clean_reply(self, value: Any, loc: str, verdict: Verdict, ctx: RequestContext) -> Any:
        if isinstance(value, dict):
            return {k: self._clean_reply(v, loc, verdict, ctx) for k, v in value.items()}
        if isinstance(value, list):
            return [self._clean_reply(v, loc, verdict, ctx) for v in value]
        if not isinstance(value, str) or not value:
            return value
        text = self._redact(value, loc, verdict, ctx, "outbound")
        if self.policy.output.enabled:
            text, found, block = output_checks.check(text, self.policy.output, ctx.canary, loc)
            verdict.findings.extend(found)
            if block:
                verdict.escalate("block", "system prompt leak")
            elif found:
                verdict.escalate("redact", "reply modified by output policy")
        return text


def _functions(msg: dict[str, Any]) -> list[dict[str, Any]]:
    calls = [c.get("function") for c in msg.get("tool_calls") or [] if isinstance(c, dict)]
    return [f for f in calls + [msg.get("function_call")] if isinstance(f, dict)]


def _own_data(values: Any) -> frozenset[str]:
    """Normalised values of the signed-in user. Short ones are skipped to avoid false matches."""
    if not isinstance(values, list):
        return frozenset()
    keys = (sensitive.key_of(v) for v in values[:50] if isinstance(v, str))
    return frozenset(k for k in keys if len(k) >= 6)


def _text_of(msg: dict[str, Any]) -> str:
    c = msg.get("content")
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        return " ".join(str(p.get("text") or "") for p in c if isinstance(p, dict))
    return ""


def blocked_response(model: str, verdict: Verdict) -> dict[str, Any]:
    return {
        "id": "aegis-blocked",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [{"index": 0, "finish_reason": "content_filter",
                     "message": {"role": "assistant", "content": REFUSAL}}],
        "aegis": {"action": verdict.action, "reason": verdict.reason,
                  "findings": [f.to_dict() for f in verdict.findings]},
    }
