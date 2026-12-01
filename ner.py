"""Task 4: named-entity recognition with a local spaCy model.

OCR returns short fragments, and spaCy does much better with context, so we:
1. Rebuild the screenshot's text: group OCR items into visual lines, order
   them left to right, and join them (" " within a line, "\\n" between lines),
   remembering where each item's text starts in the joined document.
2. Run spaCy once on the whole document.
3. Map each entity's character span back to the OCR item(s) it falls in.
   An entity that crosses two items becomes one Detection per item.
4. Filter OCR/code noise that small NER models often mislabel
   (ENV_VAR_NAMES, file paths, tokens with digits or symbols).

Runs fully offline. Setup: python -m spacy download en_core_web_sm
"""
import re
from functools import lru_cache

from schema import Detection, OCRItem

MODEL = "en_core_web_sm"

# spaCy label -> (our category, label, base score)
ENTITY_MAP = {
    "PERSON": ("name", "sensitive", 0.75),
    "GPE": ("location", "potentially_sensitive", 0.6),
    "LOC": ("location", "potentially_sensitive", 0.55),
    "FAC": ("address", "potentially_sensitive", 0.55),
    "ORG": ("organization", "potentially_sensitive", 0.5),
}

# Words that come right before a name/address in forms, emails and chats.
CONTEXT_CUES = re.compile(
    r"(name|from|to|dear|hi|hello|thanks|regards|sincerely|signed|contact|"
    r"customer|patient|employee|user|address|lives? (in|at)|ship to)\s*[:,]?\s*$",
    re.I,
)
# Street addresses are badly covered by en_core_web_sm, so add a pattern.
STREET = re.compile(
    r"\b\d{1,5}\s+(?:[A-Z][a-z]+\s){1,3}"
    r"(?:St|Street|Ave|Avenue|Rd|Road|Blvd|Boulevard|Dr|Drive|Ln|Lane|Way|Ct|Court|Pkwy|Parkway)\b\.?",
)
# Common words in technical screenshots that spaCy tends to tag as entities.
STOP_ENTITIES = {
    "python", "pip", "npm", "git", "github", "docker", "bash", "zsh", "json", "yaml",
    "api", "url", "http", "https", "sql", "postgres", "redis", "aws", "gcp", "linux",
    "macos", "windows", "ubuntu", "node", "react", "streamlit", "localhost", "true",
    "false", "none", "null", "env", "inbox", "reply", "forward", "subject", "send",
}


@lru_cache(maxsize=1)
def _nlp():
    import spacy
    try:
        return spacy.load(MODEL, disable=["lemmatizer"])
    except OSError as e:
        raise RuntimeError(f"spaCy model missing. Run: python -m spacy download {MODEL}") from e


def build_document(items: list[OCRItem]) -> tuple[str, list[tuple[int, int, OCRItem]]]:
    """Join OCR items in reading order. Returns (text, [(doc_start, doc_end, item)])."""
    if not items:
        return "", []
    rows: list[list[OCRItem]] = []
    for it in sorted(items, key=lambda i: ((i["box"][1] + i["box"][3]) / 2, i["box"][0])):
        cy = (it["box"][1] + it["box"][3]) / 2
        h = max(it["box"][3] - it["box"][1], 1)
        if rows:
            last = rows[-1][0]
            lcy = (last["box"][1] + last["box"][3]) / 2
            if abs(cy - lcy) < 0.5 * h:
                rows[-1].append(it)
                continue
        rows.append([it])

    parts, spans, pos = [], [], 0
    for r, row in enumerate(rows):
        if r:
            parts.append("\n")
            pos += 1
        for k, it in enumerate(sorted(row, key=lambda i: i["box"][0])):
            if k:
                parts.append(" ")
                pos += 1
            parts.append(it["text"])
            spans.append((pos, pos + len(it["text"]), it))
            pos += len(it["text"])
    return "".join(parts), spans


def _is_noise(text: str, label: str = "") -> bool:
    t = text.strip()
    if len(t) < 2 or t.lower() in STOP_ENTITIES:
        return True
    if re.search(r"[—–]|\.\w{1,4}\b", t):  # window titles ("zsh — deploy"), file names
        return True
    if t.isupper() and len(t) <= 5:  # acronyms: SSN, OCR, DOB
        return True
    if label == "PERSON" and not all(w[:1].isupper() for w in t.split()):
        return True
    if re.search(r"[_=/\\{}<>\[\]$#@|`]", t):  # code / paths / env vars
        return True
    if re.search(r"\d", t) and not STREET.search(t):
        return True
    if t.isupper() and len(t) > 4:  # SHOUTING_CONSTANTS, headers
        return True
    return False


def _to_detections(doc_start, doc_end, category, label, score, spans) -> list[Detection]:
    out = []
    for s, e, it in spans:
        lo, hi = max(doc_start, s), min(doc_end, e)
        if lo < hi:
            out.append(Detection(
                ocr_id=it["id"], start=lo - s, end=hi - s, category=category, label=label,
                score=round(score * (0.5 + 0.5 * it["confidence"]), 4), source="ner",
            ))
    return out


def detect(items: list[OCRItem]) -> list[Detection]:
    text, spans = build_document(items)
    if not text.strip():
        return []
    doc = _nlp()(text)
    dets: list[Detection] = []
    taken: list[tuple[int, int]] = []

    for m in STREET.finditer(text):
        dets += _to_detections(m.start(), m.end(), "address", "sensitive", 0.7, spans)
        taken.append((m.start(), m.end()))

    for ent in doc.ents:
        if ent.label_ not in ENTITY_MAP or "\n" in ent.text or _is_noise(ent.text, ent.label_):
            continue
        if any(ent.start_char < e and s < ent.end_char for s, e in taken):
            continue
        category, label, score = ENTITY_MAP[ent.label_]
        # Context like "Name:" or "Dear" makes a PERSON much more likely to be real.
        line_start = text.rfind("\n", 0, ent.start_char) + 1
        has_cue = bool(CONTEXT_CUES.search(text[line_start:ent.start_char]))
        if has_cue:
            score = min(1.0, score + 0.15)
        # A lone capitalised word ("Suite", "Thanks") is only a name if context says so,
        # or if it is the first thing on the line (chat sender names).
        if ent.label_ == "PERSON" and len(ent.text.split()) == 1 and not has_cue:
            continue
        dets += _to_detections(ent.start_char, ent.end_char, category, label, score, spans)
    return dets
