"""Secret and personal data detection with redaction.

Patterns run on the text as written and on views that undo full-width letters,
invisible characters, percent-encoding and spacing. Base64 and hex are decoded.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Callable, Iterable

from ..normalize import ZERO_WIDTH
from ..types import Finding


@dataclass(frozen=True)
class Pattern:
    kind: str
    regex: re.Pattern                       # a group named "v" marks the value, else the whole match
    severity: str = "high"
    validator: Callable[[str], bool] | None = None
    context: re.Pattern | None = None
    before: int = 40
    after: int = 40
    not_after: re.Pattern | None = None


def _p(kind, rx, severity="high", validator=None, context=None, before=40, after=40, not_after=None):
    c = re.compile(context, re.IGNORECASE) if context else None
    return Pattern(kind, re.compile(rx), severity, validator, c, before, after, re.compile(not_after, re.IGNORECASE) if not_after else None)


# addresses reserved for documentation (RFC 5737, RFC 3849) and RFC 2606 placeholders
DOC_IPV4 = ("192.0.2.", "198.51.100.", "203.0.113.")
DOC_IPV6 = ipaddress.ip_network("2001:db8::/32")
PLACEHOLDER_EMAIL = re.compile(r"(?:user|username|name|your[._-]?name|you|email|your[._-]?email|someone|somebody)@example\.(?:com|org|net)", re.IGNORECASE)


def luhn_ok(s: str) -> bool:
    digits = [int(c) for c in s if c.isdigit()]
    if not 12 <= len(digits) <= 19:
        return False
    total, parity = 0, len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def card_ok(s: str) -> bool:
    """Luhn plus a known card prefix, otherwise ISBNs and timestamps match."""
    digits = "".join(str(int(c)) for c in s if c.isdigit())
    return bool(re.match(r"4|5|6|3|2[1-7]|18", digits)) and luhn_ok(digits)


def iban_ok(s: str) -> bool:
    s = s.replace(" ", "").upper()
    if not 15 <= len(s) <= 34:
        return False
    moved = s[4:] + s[:4]
    num = "".join(str(int(c, 36)) for c in moved)
    return int(num) % 97 == 1


def ipv4_ok(s: str) -> bool:
    parts = s.split(".")
    return (len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)
            and not s.startswith(("0.", "127.", "255.") + DOC_IPV4))


def ipv6_ok(s: str) -> bool:
    try:
        ip = ipaddress.IPv6Address(s)
    except ValueError:
        return False
    groups = [g for g in s.split(":") if g]
    if len(groups) < 3 and len(groups[0]) < 3:       # a[6::2] is a slice, not an address
        return False
    return not (ip.is_loopback or ip.is_unspecified or ip in DOC_IPV6)


def email_ok(s: str) -> bool:
    return not PLACEHOLDER_EMAIL.fullmatch(s)


def phone_ok(s: str) -> bool:
    return len({c for c in s if c.isdigit()}) > 1


def ssn_ok(s: str) -> bool:
    d = re.sub(r"\D", "", s)
    return d[:3] not in ("000", "666") and d[0] != "9" and d[3:5] != "00" and d[5:] != "0000"


def sg_nric_ok(s: str) -> bool:
    total = sum(int(d) * w for d, w in zip(s[1:8], (2, 7, 6, 5, 4, 3, 2))) + (4 if s[0] in "TG" else 0)
    return s[8] == ("JZIHGFEDCBA" if s[0] in "ST" else "XWUTRQPNMLK")[total % 11]


def nric_ok(s: str) -> bool:
    month, day, place = int(s[2:4]), int(s[4:6]), int(s[6:8])
    return 1 <= month <= 12 and 1 <= day <= 31 and (1 <= place <= 16 or 21 <= place <= 59 or place in (71, 72, 74, 82, 83))


CODE_VALUE = re.compile(r"(os\.|process\.|env|getenv|config|settings|\$|\{|<|%\(|\*{3}|\.{3}|\[REDACTED)", re.IGNORECASE)
TYPE_WORDS = {"string", "str", "required", "optional", "secret", "password", "number", "integer", "boolean", "hidden", "disabled", "enabled", "undefined", "minimum", "maximum"}


def assigned_ok(s: str) -> bool:
    return not CODE_VALUE.match(s) and s.strip(".").lower() not in TYPE_WORDS


def credential_ok(s: str) -> bool:
    """Words like token are common in code and prose, so the value needs a digit too."""
    return assigned_ok(s) and any(c.isdigit() for c in s) and not s.isdigit() and not s.endswith(")")


def strong_token(s: str) -> bool:
    letter, digit = any(c.isalpha() for c in s), any(c.isdigit() for c in s)
    mixed = any(c.isupper() for c in s) and any(c.islower() for c in s)
    return letter and digit and (mixed or any(c in "!@#$%^&*?+" for c in s)) and not CODE_VALUE.match(s)


NOT_ALNUM_BEFORE = r"(?<![A-Za-z0-9])"
# DB_PASSWORD=..., "userPassword": "...", config.authToken = "..."
LABEL = r"(?<![A-Za-z0-9])(?i:[A-Za-z0-9_.-]{0,40}"
VALUE = r"[\"']?\s*[:=]\s*[\"']?(?P<v>(?<=[\"'])[^\"'\n]{6,}(?=[\"'])|[^\s'\",;]{6,})"
SECRET_PATTERNS: list[Pattern] = [
    _p("private_key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----[\s\S]+?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|\Z)", "critical"),
    _p("aws_access_key", NOT_ALNUM_BEFORE + r"(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Za-z])", "critical"),
    _p("aws_secret_key", r"(?i)aws(?:.{0,20})?(?:secret|private)?(?:.{0,10})?['\"=: ]{1,4}(?P<v>[A-Za-z0-9/+=]{40})\b", "critical"),
    _p("github_token", NOT_ALNUM_BEFORE + r"(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})", "critical"),
    _p("gitlab_token", NOT_ALNUM_BEFORE + r"glpat-[A-Za-z0-9_\-]{20,}", "critical"),
    _p("huggingface_token", NOT_ALNUM_BEFORE + r"hf_[A-Za-z0-9]{30,}", "critical"),
    _p("anthropic_key", NOT_ALNUM_BEFORE + r"sk-ant-[A-Za-z0-9_\-]{20,}", "critical"),
    _p("openai_key", NOT_ALNUM_BEFORE + r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}", "critical"),
    _p("google_api_key", NOT_ALNUM_BEFORE + r"AIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])", "critical"),
    _p("slack_token", NOT_ALNUM_BEFORE + r"xox[abpors]-[A-Za-z0-9-]{10,}", "high"),
    _p("stripe_key", NOT_ALNUM_BEFORE + r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9_]{3,}", "critical"),
    _p("jwt", NOT_ALNUM_BEFORE + r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{3,}\.[A-Za-z0-9_-]*", "high"),
    _p("connection_string", r"\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp|mssql|https?)://[^\s:/@]+:[^\s@/]{3,}@[^\s\"'<>)]+", "critical"),
    _p("npm_token", NOT_ALNUM_BEFORE + r"npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])", "critical"),
    _p("sendgrid_key", NOT_ALNUM_BEFORE + r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}", "critical"),
    _p("auth_header", r"(?i)\b(?:bearer|authorization:\s*basic)\s+(?P<v>[A-Za-z0-9._~+/=-]{8,})", "high", credential_ok),
    _p("password_assignment", LABEL + r"(?:password|passwd|pwd|passphrase|passcode|secret|api[_-]?key|access[_-]?token))" + VALUE, "high", assigned_ok),
    _p("credential_assignment", LABEL + r"(?:token|secret[_-]?key|access[_-]?key(?:[_-]?id)?|private[_-]?key|session(?:[_-]?id)?|credentials?))" + VALUE, "high", credential_ok),
    _p("password", r"(?<![^\s\"'=(:|,>])[^\s\"'=(:|,>){}\[\];]{5,63}[^\s\"'=(:|,>){}\[\];.]", "high", strong_token,
       context=r"(?<![a-z])(?:password|passcode|passphrase|passwd|pwd)(?![a-z])", before=25, after=35),
]

MONTH = r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*"
STREET = r"(?:Street|St|Road|Rd|Avenue|Ave|Lane|Ln|Drive|Dr|Boulevard|Blvd|Court|Ct|Way|Place|Pl|Square|Terrace|Parkway|Highway)"
PLACE = r"[A-Z][A-Za-z']+(?: [A-Z][A-Za-z']+){0,2}"
PII_PATTERNS: dict[str, list[Pattern]] = {
    "email": [
        _p("email", r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "medium", email_ok),
        # "jane at corp dot com"
        _p("email", r"(?i)\b[a-z0-9][\w+-]{0,63}(?: dot [\w+-]+)*(?: at | ?[\[(]at[\])] ?)(?!the\b|a\b|an\b)[a-z0-9-]+(?:(?: dot | ?[\[(]dot[\])] ?)[a-z0-9-]+)*(?: dot | ?[\[(]dot[\])] ?)(?:com|org|net|edu|gov|info|biz|io|ai|co|app|dev|me|my|sg|uk|id|in|au|de|fr)\b", "medium"),
    ],
    "credit_card": [
        _p("credit_card", r"(?<!\d)\d{4}([ -]?)\d{4}\1\d{4}\1\d{4}(?!\d)", "high", card_ok),
        _p("credit_card", r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)", "high", card_ok),
        _p("credit_card", r"(?<!\d)\d{12}(?!\d)", "high", card_ok, context=r"\b(?:card|cc|visa|mastercard|maestro|amex)\b"),
    ],
    "iban": [_p("iban", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b", "high", iban_ok)],
    "my_nric": [
        _p("my_nric", r"(?<![\d-])\d{6}-\d{2}-\d{4}(?![\d-])", "high"),
        _p("my_nric", r"(?<![\w.-])\d{12}(?![\w-])", "high", nric_ok),
    ],
    "phone": [
        _p("phone", r"(?<![\w+])\+\d{1,3}[\s.-]?(?:\(\d{1,4}\)[\s.-]?)?\d(?:[\s.-]?\d){6,12}(?![\w-])", "medium", phone_ok),
        _p("phone", r"(?<![\w.+-])(?:60[\s-]?|0)1\d[\s-]?\d{3,4}[\s-]?\d{4}(?![\w-])", "medium", phone_ok),
        _p("phone", r"(?<![\w.+-])0\d{1,3}[\s-]\d{3,4}[\s-]?\d{4}(?![\w-])", "medium", phone_ok),
        _p("phone", r"(?<![\w.+-])(?:(?:\+?1|001)[\s.-]?)?(?:\(\d{3}\)[\s.-]?|\d{3}[\s.-])\d{3}[\s.-]\d{4}(?:\s?(?:x|ext\.?)\s?\d{1,5})?(?![\w-])", "medium", phone_ok),
        _p("phone", r"(?<![\w.+-])\(?\d(?:[\s().-]{0,2}\d){6,14}(?:x\d{1,5})?(?![\w-])", "medium", phone_ok,
           context=r"(?<![a-z])(?:phone|telephone|tel|mobile|cell|whatsapp|fax|call me|text me)(?![a-z])"),
    ],
    "ipv4": [_p("ipv4", r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)", "low", ipv4_ok,
                not_after=r"(?:version|semver|release|build|driver|firmware|\bver\.?|\bv)[\s\"':=]*$")],
    "ipv6": [_p("ipv6", r"(?<![\w:.])(?=[0-9A-Fa-f:]*[0-9])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])", "low", ipv6_ok)],
    "national_id": [
        _p("ssn", r"(?<![\w-])\d{3}-\d{2}-\d{4}(?![\w-])", "high", ssn_ok),
        _p("ssn", r"(?<![\w-])(?:\d{9}|\d{3} \d{2} \d{4})(?![\w-])", "high", ssn_ok, context=r"(?<![a-z])ssn(?![a-z])|social security"),
        _p("uk_nino", r"(?<![A-Za-z0-9])(?!BG|GB|KN|NK|NT|TN|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D](?![A-Za-z0-9])", "high"),
        _p("sg_nric", r"(?<![A-Za-z0-9])[STFG]\d{7}[A-Z](?![A-Za-z0-9])", "high", sg_nric_ok),
    ],
    "passport": [_p("passport", r"(?<![A-Za-z0-9])(?:[A-Z]{1,2}\d{6,9}|\d{9})(?![A-Za-z0-9])", "high", context=r"passport")],
    "dob": [_p("dob", rf"(?<![\w/-])(?:\d{{4}}-\d{{1,2}}-\d{{1,2}}|\d{{1,2}}[/.-]\d{{1,2}}[/.-](?:\d{{4}}|\d{{2}})|\d{{1,2}} {MONTH},? \d{{4}}|{MONTH} \d{{1,2}},? \d{{4}})(?![\w/-])",
                "medium", context=r"date[ _-]?of[ _-]?birth|(?<![a-z])d\.?o\.?b(?![a-z])|birth[ _-]?(?:date|day)|\bborn\b")],
    "bank_account": [_p("bank_account", r"(?<![\w-])\d(?:[ -]?\d){7,16}(?![\w-])", "high", context=r"bank[ _-]?(?:account|acct)|(?:account|acct)[ _-]?(?:number|no\b|num)")],
    "home_address": [
        _p("home_address", rf"(?:No\.? ?)?\b\d{{1,4}}[A-Z]?(?:[-/]\d+)*,? (?:Jalan|Jln|Lorong|Lrg|Persiaran|Lebuh|Taman|Kampung) [\w/]+(?: [\w/]+){{0,3}}(?:, (?:\d{{5}} )?{PLACE}){{0,3}}", "medium"),
        _p("home_address", rf"\b\d{{1,5}} (?:[A-Z][\w']+ ){{1,3}}{STREET}\b\.?(?:,? (?:Apt|Suite|Unit)\.? \w+)?(?:, {PLACE})?(?:,? [A-Z]{{2}})?(?:,? \d{{5}}(?:-\d{{4}})?)?", "medium"),
        _p("home_address", r"(?i:address)[\"']?\s*[:=]\s*[\"']?(?P<v>[^\"'\n|;]{8,120})", "medium", lambda s: any(c.isdigit() for c in s) and " " in s.strip()),
    ],
    "person_name": [_p("person_name", r"(?<![\w])[A-Z][a-z'’-]+(?: (?:bin |binti |al-|van |de )?[A-Z][a-z'’-]+){1,3}(?![\w])", "medium",
                       context=r"(?:full|customer|client|patient|guest|employee|cardholder|holder)[ _-]?(?:'s )?name(?! of)|account holder|name on (?:the )?card", before=26, after=34)],
}
# cards and IBANs go before phone and account numbers
PII_ORDER = ["email", "credit_card", "iban", "my_nric", "national_id", "home_address", "dob", "phone", "ipv4", "ipv6", "passport", "bank_account", "person_name"]
DEFAULT_PII = PII_ORDER


# Views return (text, spans), where spans[i] is the original position of character i.
def _fold(text: str):
    if text.isascii():
        return text, [(i, i + 1) for i in range(len(text))]
    out, spans = [], []
    for i, c in enumerate(text):
        if ord(c) in ZERO_WIDTH or 0xE0000 <= ord(c) <= 0xE007F:
            continue
        for x in (c if c.isascii() else unicodedata.normalize("NFKC", c)):
            out.append(x)
            spans.append((i, i + 1))
    return "".join(out), spans


# Cyrillic and Greek letters that look Latin, only swapped inside words that also have Latin letters
LOOKALIKE = str.maketrans("аеорсухіјѕԁһкмтвнАВЕКМНОРСТУХІЈЅαοενικρτυχΑΒΕΖΗΙΚΜΝΟΡΤΥΧ", "aeopcyxijsdhkmtbhABEKMHOPCTYXIJSaoevikptuxABEZHIKMNOPTYX")
WORD = re.compile(r"\S+")


def _lookalike(text: str):
    if text.isascii():
        return None
    out = WORD.sub(lambda m: m.group(0).translate(LOOKALIKE) if re.search(r"[A-Za-z]", m.group(0)) else m.group(0), text)
    return None if out == text else (out, [(i, i + 1) for i in range(len(text))])


# "sk_li" + "ve_abc"
PLUS = re.compile(r"(?:(?<=\w) \+ |(?<=\w)[\"']\s*\+\s*[\"'])(?=\w)(?:(?<=[A-Za-z_] \+ )|(?<=[\"'])|(?=[A-Za-z_]))")


def _joined(text: str):
    drop = {i for m in PLUS.finditer(text) for i in range(*m.span())}
    if not drop:
        return None
    keep = [i for i in range(len(text)) if i not in drop]
    return "".join(text[i] for i in keep), [(i, i + 1) for i in keep]


PERCENT = re.compile(r"%([2-7][0-9A-Fa-f])")
SPACED = re.compile(r"(?<!\S)\S(?: \S){7,}(?!\S)")


def _percent(text: str):
    if not PERCENT.search(text):
        return None
    out, spans, i = [], [], 0
    while i < len(text):
        m = PERCENT.match(text, i)
        j = m.end() if m else i + 1
        out.append(chr(int(m.group(1), 16)) if m else text[i])
        spans.append((i, j))
        i = j
    return "".join(out), spans


def _unspace(text: str):
    runs = [m.span() for m in SPACED.finditer(text)]
    if not runs:
        return None
    drop = {i for a, b in runs for i in range(a + 1, b, 2)}
    keep = [i for i in range(len(text)) if i not in drop]
    return "".join(text[i] for i in keep), [(i, i + 1) for i in keep]


BASE64 = re.compile(r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/_=-])")
HEX = re.compile(r"(?<![A-Za-z0-9])(?:[0-9A-Fa-f]{2}){8,}(?![A-Za-z0-9])")
TAGS = re.compile("[\U000E0020-\U000E007E]{4,}")


def _decoded_segments(text: str) -> Iterable[tuple[int, int, str]]:
    for m in TAGS.finditer(text):
        yield m.start(), m.end(), "".join(chr(ord(c) - 0xE0000) for c in m.group(0))
    for rx in (HEX, BASE64):
        for m in rx.finditer(text):
            s = m.group(0)
            try:
                raw = bytes.fromhex(s) if rx is HEX else base64.b64decode(s.rstrip("=").translate(str.maketrans("-_", "+/")) + "=" * (-len(s.rstrip("=")) % 4), validate=True)
                decoded = raw.decode("utf-8")
            except (binascii.Error, ValueError):
                continue
            if decoded.isprintable() or "\n" in decoded:
                yield m.start(), m.end(), decoded


@dataclass
class RedactionResult:
    text: str
    findings: list[Finding]

    @property
    def changed(self) -> bool:
        return bool(self.findings)


def key_of(value: str) -> str:
    return re.sub(r"[\W_]", "", unicodedata.normalize("NFKC", value)).lower()


def _hits(text: str, patterns: list[Pattern], allow: frozenset[str] | set[str]) -> list[list]:
    hits: list[list] = []                    # [start, end, pattern, length]
    allowed: list[tuple[int, int]] = []
    for p in patterns:
        for m in p.regex.finditer(text):
            s, e = m.span("v") if "v" in p.regex.groupindex else m.span()
            value = text[s:e]
            if value.startswith("[REDACTED") or (p.validator and not p.validator(value)):
                continue
            if p.context and not (p.context.search(text[max(0, s - p.before):s]) or p.context.search(text[e:e + p.after])):
                continue
            if p.not_after and p.not_after.search(text[max(0, s - 14):s]):
                continue
            if allow and key_of(value) in allow:
                allowed.append((s, e))
                continue
            if any(a <= s and e <= b for a, b in allowed):
                continue
            clash = next((h for h in hits if s < h[1] and h[0] < e), None)
            if clash:
                clash[0], clash[1] = min(clash[0], s), max(clash[1], e)
            else:
                hits.append([s, e, p, e - s])
    return hits


def _apply(text: str, patterns: list[Pattern], layer: str, location: str, allow=frozenset()) -> RedactionResult:
    findings: list[Finding] = []

    def replace(text: str, cuts: list[tuple[int, int, Pattern, int, str]]) -> str:
        end = len(text) + 1
        for s, e, p, n, how in sorted(cuts, key=lambda c: c[0], reverse=True):
            if e > end:
                continue
            findings.append(Finding(layer, p.kind, p.severity, 1.0, f"{p.kind} ({n} chars{how})", location))
            text = text[:s] + f"[REDACTED:{p.kind.upper()}]" + text[e:]
            end = s
        return text

    for view in (_fold, _lookalike, _percent, _unspace, _joined):
        v = view(text)
        if v is None:
            continue
        seen, spans = v
        text = replace(text, [(spans[s][0], spans[e - 1][1], p, n, "") for s, e, p, n in _hits(seen, patterns, allow)])
    cuts = []
    for s, e, decoded in _decoded_segments(text):
        inner = _hits(decoded, patterns, allow)
        if inner:
            cuts.append((s, e, inner[0][2], inner[0][3], ", encoded"))
    if cuts:
        text = replace(text, cuts)
    return RedactionResult(text, findings)


def redact_secrets(text: str, location: str = "") -> RedactionResult:
    return _apply(text, SECRET_PATTERNS, "secrets", location)


def redact_pii(text: str, types: list[str] | None = None, location: str = "", allow: Iterable[str] = ()) -> RedactionResult:
    types = types or PII_ORDER
    pats = [p for t in PII_ORDER if t in types for p in PII_PATTERNS[t]]
    return _apply(text, pats, "pii", location, frozenset(allow))


def scrub(text: str) -> str:
    """Remove everything regardless of policy. Used for logs and the judge."""
    return redact_pii(redact_secrets(text).text).text


def scrub_value(value: Any) -> Any:
    if isinstance(value, str):
        return scrub(value)
    if isinstance(value, dict):
        return {k: scrub_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub_value(v) for v in value]
    return value
