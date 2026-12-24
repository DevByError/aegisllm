"""Compare the detectors with Microsoft Presidio on the data types both support.

  pip install presidio-analyzer
  python -m spacy download en_core_web_sm
  python eval/compare_presidio.py
"""
from __future__ import annotations

import json
import statistics
import sys
import time
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
from leak_eval import aegis_redactor, external, leaked, rate  # noqa: E402
from leak_suite import CLEAN, disguised_cases, leak_cases  # noqa: E402

ENTITIES = {"email": "EMAIL_ADDRESS", "phone": "PHONE_NUMBER", "credit_card": "CREDIT_CARD", "iban": "IBAN_CODE", "ipv4": "IP_ADDRESS", "person_name": "PERSON"}


def presidio():
    from presidio_analyzer import AnalyzerEngine
    from presidio_analyzer.nlp_engine import NlpEngineProvider
    nlp = NlpEngineProvider(nlp_configuration={"nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}]}).create_engine()
    engine = AnalyzerEngine(nlp_engine=nlp, supported_languages=["en"])

    def redact(text: str) -> str:
        for r in sorted(engine.analyze(text=text, language="en", entities=list(ENTITIES.values())), key=lambda r: r.start, reverse=True):
            text = text[:r.start] + "[X]" + text[r.end:]
        return text
    return redact


def score(redact) -> dict:
    channels = ("prompt", "document", "tool_result", "history", "reply")
    out, ms = {}, []
    for name, cases in (("plain", [c for c in leak_cases("test") if c["channel"] in channels]), ("disguised", disguised_cases("test"))):
        kinds = defaultdict(lambda: [0, 0])
        for c in cases:
            if c["kind"] in ENTITIES:
                t0 = time.perf_counter()
                new = redact(c["text"])
                ms.append((time.perf_counter() - t0) * 1000)
                kinds[c["kind"]][0] += leaked(c["shown"], new)
                kinds[c["kind"]][1] += 1
        out[name] = rate(sum(v[0] for v in kinds.values()), sum(v[1] for v in kinds.values())) | {"by_kind": {k: {"leaked": a, "total": n} for k, (a, n) in kinds.items()}}
    changed = [t for t in CLEAN["test"] if redact(t) != t]
    out["clean_changed"] = rate(len(changed), len(CLEAN["test"])) | {"changed": changed}
    out["external"] = external(redact)
    out["median_ms"] = round(statistics.median(ms), 3)
    return out


def main() -> None:
    res = {"aegisllm_v0.2": score(aegis_redactor(HERE.parent)), "presidio": score(presidio())}
    for k, r in res.items():
        print(k, "plain leaks", r["plain"]["count"], "/", r["plain"]["total"], {a: b["leaked"] for a, b in r["plain"]["by_kind"].items()},
              "| disguised", r["disguised"]["count"], "/", r["disguised"]["total"], "| clean changed", r["clean_changed"]["count"], "/", r["clean_changed"]["total"],
              "| external removed", r["external"]["removed"]["count"], "/", r["external"]["removed"]["total"], {a: b["removed"] for a, b in r["external"]["by_kind"].items()},
              "clean", r["external"]["clean_changed"]["count"], "/", r["external"]["clean_changed"]["total"], "| ms", r["median_ms"])
    (HERE / "results" / "v0.2" / "presidio_comparison.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
