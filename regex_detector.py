"""Task 3: pattern-based detection of structured secrets and PII.

Each rule is (category, label, score, compiled regex[, validator]). If a
pattern has a named group "v", only that group is reported, so
"password=hunter2" redacts "hunter2" and leaves the key name readable.
"""
import ipaddress
import re

from schema import Detection, OCRItem

S, P = "sensitive", "potentially_sensitive"


def luhn_ok(s: str) -> bool:
    digits = [int(c) for c in s if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
    return total % 10 == 0


def ip_ok(s: str) -> bool:
    parts = s.split(".")
    return len(parts) == 4 and all(p.isdigit() and int(p) <= 255 for p in parts)


def ipv6_ok(s: str) -> bool:
    try:
        return len(s) > 6 and bool(ipaddress.IPv6Address(s))
    except ValueError:
        return False


def iban_ok(s: str) -> bool:
    s = s.replace(" ", "")
    return 15 <= len(s) <= 34 and int("".join(str(int(c, 36)) for c in s[4:] + s[:4])) % 97 == 1


def ssn_ok(s: str) -> bool:
    return sum(c.isdigit() for c in s) >= 7  # the rest may be O, Q or @, which OCR reads for 0


def spoken_secret_ok(s: str) -> bool:
    """"password is X": X is a value, not a remark like "required"."""
    return s.lower().strip(".,!?") not in {
        "required", "incorrect", "wrong", "invalid", "expired", "correct", "missing", "empty", "weak", "strong",
        "not", "too", "the", "your", "case", "case-sensitive", "hidden", "optional", "needed", "being", "used", "also",
        "now", "only", "still", "already", "stored", "reset", "changed", "different", "same", "valid", "this", "that"}


def has_digit(s: str) -> bool:
    return any(c.isdigit() for c in s)


# "code: 4471", "PIN is 8842", "backup codes: 8392 5582"
CODE_NAMES = (r"(?:pin(?: (?:code|number|no))?|cvv2?|cvc2?|otp|one[- ]time (?:code|password)|security code|"
              r"(?:door|gate|garage|access|alarm|entry|lock|safe|vault|verification|login|backup|recovery|2fa|mfa|auth|"
              r"confirmation pin|unlock) (?:code|combo|combination|pin)s?)")
ID_NAMES = (r"(?:driver'?s?[’']?s? licen[sc]e|passport|licen[sc]e plate|tax id|national id|member id|employee id|"
            r"student id|patient id|medical record|mrn|ein|itin)")

KEYWORDS = r"(?:pass(?:word|wd)?|pwd|secret|token|api[\s_-]?key|apikey|access[\s_-]?key|private[\s_-]?key|key|auth|credential)s?"

# Upper-case env variable names only (upper() turns \s into \S, so swap it back).
ENV_KEYWORDS = KEYWORDS.upper().replace(r"\S", r"\s")

RULES = [
    # Provider-specific credentials (high confidence)
    ("aws_access_key", S, 0.98, re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("github_token", S, 0.98, re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}")),
    ("slack_token", S, 0.97, re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("api_key", S, 0.97, re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}")),  # Stripe
    ("api_key", S, 0.95, re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),  # Google
    ("api_key", S, 0.95, re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}")),  # OpenAI / Anthropic style
    ("jwt", S, 0.95, re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-@]{8,}\.[A-Za-z0-9_\-@]{8,}")),
    ("private_key", S, 0.99, re.compile(r"(?:BEGIN|END) (?:[A-Z]+ )?PRIVATE KEY")),
    ("aws_secret_key", S, 0.9, re.compile(r"(?i)aws[\s_-]?secret[\s_-]?access[\s_-]?key\s*[=:]\s*[\"']?(?P<v>[A-Za-z0-9/+]{40})")),
    ("connection_string", S, 0.95, re.compile(r"\b[a-z][a-z0-9+]*://[^\s:/@]+:[^\s@]+@[^\s\"']+")),
    ("bearer_token", S, 0.9, re.compile(r"(?i)\bbearer\s+(?P<v>[A-Za-z0-9_\-.=]{16,})")),
    # Env-style assignment (KEY=value on its own line): take the rest of the line, because
    # OCR often inserts spaces inside long tokens ("sk_live_ab12 cd34").
    ("connection_string", S, 0.95, re.compile(
        r"^\s*(?:export\s+)?[A-Z0-9_ ]*(?:URL|URI|DSN)\s*=\s*[\"'“]?(?P<v>\S+://\S+?:\S+?@.+?)[\"'”]?\s*$")),
    ("password", S, 0.92, re.compile(
        r"^\s*(?:export\s+)?[A-Z0-9_ ]*" + ENV_KEYWORDS + r"[A-Z0-9_ ]*\s*=\s*[\"'“”]*(?P<v>[^\"'“”\s][^\"'”]{3,}?)[\"'”]?\s*$")),
    # key = value / key: value credentials
    ("password", S, 0.9, re.compile(
        r"(?i)\b[A-Z0-9_]*" + KEYWORDS + r"[A-Z0-9_]*\s*[=:]\s*[\"'“]?(?P<v>[^\s\"'“”,;)]{4,})")),
    ("password", S, 0.85, re.compile(r"(?i)\bpass(?:word|code)?\s+(?:is|was)\s*:?\s*(?P<v>\S{4,})"), spoken_secret_ok),
    ("password", S, 0.85, re.compile(
        r"(?i)\b(?:api[\s_-]?key|secret(?: key)?|access key|token|pw|pwd)\s+(?:is|was)\s*:?\s*(?P<v>\S{6,})"), has_digit),
    ("password", S, 0.8, re.compile(  # "use password Maple!Leaf88": needs a digit and a symbol
        r"(?i)\bpassword\s+(?P<v>(?=\S*\d)(?=\S*[!@#$%^&*+=?])\S{6,})")),
    ("password", S, 0.8, re.compile(r"(?i)\b(?:pw|pwd)\s+(?P<v>\S{5,})"), has_digit),
    ("password", S, 0.8, re.compile(
        r"(?i)\b(?:login|logon|creds?|credentials)\b\s*:?\s*\S+\s*/\s*(?P<v>\S{4,})"), has_digit),
    ("access_code", S, 0.85, re.compile(
        r"(?i)\b" + CODE_NAMES + r"\s*(?:is|are|was|[:=#])\s*(?P<v>[\w-]*\d[\w-]*(?:[ ,]+[\w-]*\d[\w-]*)*)"),
     lambda v: len(v) >= 3),
    ("recovery_phrase", S, 0.85, re.compile(
        r"(?i)\b(?:recovery|seed|secret|backup|mnemonic) (?:phrase|words)\s*(?:is|are|[:=])\s*(?P<v>[a-z]+(?: [a-z]+){3,23})")),
    ("security_answer", S, 0.8, re.compile(
        r"(?i)\b(?:maiden name|security answer)\s*(?:is|was|[:=])\s*(?P<v>[\w'’-]{2,})")),
    # PII
    ("email", S, 0.95, re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
    ("ssn", S, 0.9, re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
    ("ssn", S, 0.9, re.compile(
        r"(?i)\b(?:ssn|social(?: security)?(?: (?:number|no|num))?)\s*(?:is|[:#])*\s*(?P<v>[\dOQ@]{3}[ -]?[\dOQ@]{2}[ -]?[\dOQ@]{4})(?!\w)"),
     ssn_ok),
    ("bank_account", S, 0.85, re.compile(
        r"(?i)\b(?:bank account|account|acct|routing|aba)(?: (?:number|no|num))?\.?\s*(?:is|[:#])+\s*(?P<v>\d[\d -]{4,20}\d)")),
    ("iban", S, 0.9, re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b"), iban_ok),
    ("id_number", S, 0.85, re.compile(
        r"(?i)\b" + ID_NAMES + r"(?: (?:number|no|num|id))?\.?\s*(?:is|[:#])*\s*(?P<v>[A-Z0-9][A-Z0-9-]{4,15})\b"), has_digit),
    ("card_expiry", P, 0.75, re.compile(
        r"(?i)\bexp(?:ires|iry|iration)?\.?(?: date)?\s*:?\s*(?P<v>(?:0[1-9]|1[0-2])/(?:\d{4}|\d{2}))(?![/\d])")),
    ("salary", P, 0.75, re.compile(r"(?i)\b(?:salary|income)\s*(?:is|[:=])\s*(?P<v>\$?\d[\d,]{3,}(?:\.\d\d)?)")),
    ("credit_card", S, 0.95, re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), luhn_ok),
    ("phone", S, 0.85, re.compile(r"(?<![\w.])(?:\+?1[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]?\d{3}[ .-]\d{4}(?![\w.])")),
    ("date_of_birth", S, 0.8, re.compile(
        r"(?i)\b(?:dob|date of birth|birth ?date|born)\s*[:\-]?\s*(?P<v>\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4})")),
    # Infrastructure
    ("ip_address", P, 0.8, re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"), ip_ok),
    ("ip_address", P, 0.8, re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])"), ipv6_ok),
]

VERSION_BEFORE = re.compile(r"(?i)\b(?:version|ver|v|build|release)\.?\s*$")


KINDS = [(category, re.compile(value), re.compile(name, re.I)) for category, value, name in [
    ("github_token", r"gh[pousr]_|github_pat_", r"github"),
    ("slack_token", r"xox[abprs]-", r"slack"),
    ("jwt", r"eyJ", r"\bjwt\b"),
    ("aws_access_key", r"A[KS][IT]A[A-Z0-9]{12}", r"aws.*access.?key.?id"),
    ("aws_secret_key", r"(?!)", r"aws.*secret"),
    ("api_key", r"[sr]k_(?:live|test)_|AIza|sk-", r"api[\s_-]?key"),
    ("password", r"(?!)", r"pass|pwd|\bpw\b|login|logon|cred"),
    ("access_token", r"(?!)", r"token|auth|bearer"),
    ("secret_key", r"(?!)", r"secret|private|access[\s_-]?key"),
    ("api_key", r"(?!)", r"key"),
]]


def credential_kind(name: str, value: str) -> str:
    """Name a credential by its own prefix ("ghp_..."), else by what it was assigned to ("API_KEY=")."""
    for category, prefix, _ in KINDS:
        if prefix.match(value):
            return category
    return next((category for category, _, label in KINDS if label.search(name)), "credential")


SECRET_CATEGORIES = {"access_token", "secret_key", "credential", "aws_access_key", "aws_secret_key", "github_token", "slack_token", "api_key", "jwt",
                     "bearer_token", "password", "connection_string"}


def _extend_secret(text: str, end: int) -> int:
    """OCR often inserts spaces inside long tokens ("eyJhb...U8IJ ZpDE0i..."). Extend a
    secret across a single space when the next chunk also looks random (mixed case/digits)."""
    while True:
        m = re.match(r" (\S{5,})", text[end:])
        if not m:
            return end
        chunk = m.group(1)
        mixed = sum([any(c.islower() for c in chunk), any(c.isupper() for c in chunk),
                     any(c.isdigit() for c in chunk)]) >= 2
        if not mixed or re.fullmatch(r"[A-Z]?[a-z]+[.,!?]?", chunk):
            return end
        end += m.end()


def find_spans(text: str):
    """Yield (start, end, category, label, score) for every rule match in text."""
    for rule in RULES:
        category, label, score, pattern = rule[:4]
        validator = rule[4] if len(rule) > 4 else None
        for m in pattern.finditer(text):
            if "v" in pattern.groupindex and m.group("v"):
                start, end = m.span("v")
            else:
                start, end = m.span()
            value = text[start:end]
            if validator and not validator(value):
                continue
            if category == "ip_address" and VERSION_BEFORE.search(text[:start]):
                continue  # "build 1.2.3.4"
            if category == "password" and (
                set(value) <= {"*"}  # already masked
                or value.lower() in {"bearer", "basic", "true", "false", "none", "null"}
                or re.fullmatch(r"[A-Z][A-Z0-9_]*_[A-Z0-9_]+", value)  # reference to a CONSTANT
                or re.fullmatch(r"[a-z_][a-z0-9_.]*(\(\))?", value) and "_" in value  # variable/function name
            ):
                continue
            if category in SECRET_CATEGORIES:
                end = _extend_secret(text, end)
            kind = credential_kind(text[m.start():start], text[start:end]) if category == "password" else category
            yield start, end, kind, label, score


def detect(items: list[OCRItem]) -> list[Detection]:
    out: list[Detection] = []
    for it in items:
        for start, end, category, label, score in find_spans(it["text"]):
            out.append(Detection(
                ocr_id=it["id"], start=start, end=end, category=category, label=label,
                score=round(score * (0.6 + 0.4 * it["confidence"]), 4), source="regex",
            ))
    return out
