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

5. Keep an entity only with evidence, because UI text is full of Title Case that
   looks like names ("Baby Bedroom"). A person needs two models to agree, or a cue
   ("Name:", "Hi,"). Organizations and places need a cue ("Company:", "Ships to").

Runs fully offline. Setup: python -m spacy download en_core_web_sm en_core_web_md (one command each)
"""
import re
from functools import lru_cache

from schema import Detection, OCRItem

MODEL = "en_core_web_sm"
MODEL_2 = "en_core_web_md"  # second opinion on names
MIN_OCR_CONF = 0.4  # icons and photos come out of OCR as low-confidence junk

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
    r"(?:\b(?:name|from|to|cc|signed|contact|customer|patient|employee|user|ship to|bill to)\s*[:;]"
    r"|\b(?:dear|hi|hello|hey|thanks|regards|sincerely|welcome back|signed in as|logged in as)\b[,:]?)\s*$",
    re.I,
)
ORG_CUES = re.compile(r"\b(?:company|employer|organi[sz]ation|works? (?:at|for)|employed (?:at|by))\s*:?\s*$", re.I)
PLACE_CUES = re.compile(
    r"\b(?:city|town|location|address|lives? (?:in|at)|(?:ships?|shipping|deliver(?:y|ing)?) to)\s*:?\s*$", re.I)
# spaCy misses short account greetings ("Hi, Shaz K").
GREETING = re.compile(
    r"\b(?:[Hh]i|[Hh]ello|[Hh]ey|[Dd]ear|[Ww]elcome back|[Ss]igned in as|[Ll]ogged in as)[,:]? "
    r"(?P<v>[A-Z][a-z'’-]+(?: [A-Z][a-z'’-]*\.?(?![a-z]))?)")
# Form fields, at the start of a line so "Product Name:" doesn't count.
NAME_FIELD = re.compile(
    r"(?m)^\W*(?:(?:[Ff]ull|[Ff]irst|[Ll]ast|[Pp]atient|[Cc]ustomer|[Ee]mployee|[Cc]ardholder) )?[Nn]ame\s*: *"
    r"(?P<v>[A-Z][\w'’-]+(?: [A-Z][\w'’.-]*){1,2})")
# Chat senders: a name directly followed by a time.
SENDER = re.compile(r"(?m)^\W*(?P<v>[A-Z][\w'’-]+(?: [A-Z][\w'’-]+){1,2}) {1,4}\d{1,2}:\d{2} ?[AaPp][Mm]\b")
ORG_FIELD = re.compile(r"(?m)^\W*(?:[Cc]ompany|[Ee]mployer|[Oo]rgani[sz]ation)(?: name)?\s*: *(?P<v>[A-Z][\w&'’.-]*(?: [A-Z&][\w&'’.-]*){0,4})")
NOT_NAMES = {"all", "team", "everyone", "there", "customer", "sir", "madam", "guys", "folks", "world", "again", "to",
             "user", "guest", "friend", "friends", "hiring", "customers", "both", "valued"}
CITY_ZIP = re.compile(r"\b[A-Z][a-z]+(?: [A-Z][a-z]+)?(?:, ?(?:[A-Z]{2},? ?)?| [A-Z]{2},? ?)\d{5}(?:-\d{4})?\b")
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


@lru_cache(maxsize=2)
def _nlp(model: str = MODEL):
    import spacy
    try:
        return spacy.load(model, disable=["lemmatizer"])
    except OSError as e:
        raise RuntimeError(f"spaCy model missing. Run: python -m spacy download {model}") from e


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


def _ordinary_words(text: str) -> bool:
    """True for "Baby Bedroom": without the capitals, no word still reads as a proper noun.
    ponytail: also rejects names made of plain words ("Will Rose") unless a cue precedes them."""
    words = _nlp(MODEL_2)(f"the {text.lower()} is here")[1:-2]
    return all(w.pos_ != "PROPN" for w in words)


def detect(items: list[OCRItem]) -> list[Detection]:
    text, spans = build_document([it for it in items if it["confidence"] >= MIN_OCR_CONF])
    if not text.strip():
        return []
    dets: list[Detection] = []
    taken: list[tuple[int, int]] = []

    def add(start, end, *rest):
        if not any(start < e and s < end for s, e in taken):
            dets.extend(_to_detections(start, end, *rest, spans))
            taken.append((start, end))

    for pattern in (STREET, CITY_ZIP):
        for m in pattern.finditer(text):
            add(m.start(), m.end(), "address", "sensitive", 0.7)
    for m in [*NAME_FIELD.finditer(text), *GREETING.finditer(text)]:
        if m.group("v").split()[0].lower() not in NOT_NAMES:
            add(*m.span("v"), "name", "sensitive", 0.8)

    for m in SENDER.finditer(text):
        if not _ordinary_words(m.group("v")):  # "Last Updated 3:30 PM"
            add(*m.span("v"), "name", "sensitive", 0.8)
    for m in ORG_FIELD.finditer(text):
        add(*m.span("v"), "organization", "potentially_sensitive", 0.7)

    people = [(e.start_char, e.end_char) for e in _nlp(MODEL_2)(text).ents if e.label_ == "PERSON"]
    for ent in _nlp()(text).ents:
        if ent.label_ not in ENTITY_MAP or "\n" in ent.text or _is_noise(ent.text, ent.label_):
            continue
        category, label, score = ENTITY_MAP[ent.label_]
        before = text[text.rfind("\n", 0, ent.start_char) + 1:ent.start_char]
        if ent.label_ == "PERSON":
            agreed = len(ent.text.split()) > 1 and any(s < ent.end_char and ent.start_char < e for s, e in people)
            if not (CONTEXT_CUES.search(before) or agreed and not _ordinary_words(ent.text)):
                continue
            score += 0.15
        elif not (ORG_CUES if ent.label_ == "ORG" else PLACE_CUES).search(before):
            continue
        add(ent.start_char, ent.end_char, category, label, score)
    return dets
