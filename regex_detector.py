"""Task 3: pattern-based detection of structured secrets and PII.

Each rule is (category, label, score, compiled regex[, validator]). If a
pattern has a named group "v", only that group is reported, so
"password=hunter2" redacts "hunter2" and leaves the key name readable.
"""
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
    ("jwt", S, 0.95, re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("private_key", S, 0.99, re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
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
    ("password", S, 0.85, re.compile(r"(?i)\bpass(?:word|code)?\s+(?:is|was)\s*:?\s*(?P<v>\S{4,})")),
    # PII
    ("email", S, 0.95, re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
    ("ssn", S, 0.9, re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
    ("credit_card", S, 0.95, re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), luhn_ok),
    ("phone", S, 0.85, re.compile(r"(?<![\w.])(?:\+?1[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]?\d{3}[ .-]\d{4}(?![\w.])")),
    ("date_of_birth", S, 0.8, re.compile(
        r"(?i)\b(?:dob|date of birth|birth ?date|born)\s*[:\-]?\s*(?P<v>\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4})")),
    # Infrastructure
    ("ip_address", P, 0.8, re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"), ip_ok),
]


SECRET_CATEGORIES = {"aws_access_key", "aws_secret_key", "github_token", "slack_token", "api_key", "jwt",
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
            if category == "password" and (
                set(value) <= {"*"}  # already masked
                or value.lower() in {"bearer", "basic", "true", "false", "none", "null"}
                or re.fullmatch(r"[A-Z][A-Z0-9_]*_[A-Z0-9_]+", value)  # reference to a CONSTANT
                or re.fullmatch(r"[a-z_][a-z0-9_.]*(\(\))?", value) and "_" in value  # variable/function name
            ):
                continue
            if category in SECRET_CATEGORIES:
                end = _extend_secret(text, end)
            yield start, end, category, label, score


def detect(items: list[OCRItem]) -> list[Detection]:
    out: list[Detection] = []
    for it in items:
        for start, end, category, label, score in find_spans(it["text"]):
            out.append(Detection(
                ocr_id=it["id"], start=start, end=end, category=category, label=label,
                score=round(score * (0.6 + 0.4 * it["confidence"]), 4), source="regex",
            ))
    return out
