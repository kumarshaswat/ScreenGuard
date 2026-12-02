"""Task 6: merge detections from regex, NER and the classifier into Findings.

Steps
1. Drop detections labelled "safe".
2. Within each OCR item, union overlapping/adjacent spans from the *specific*
   detectors (regex, ner) into one finding. The most severe label wins and
   the category comes from the most trusted source (regex > ner > classifier).
3. Classifier detections usually cover a whole OCR line. If one overlaps a
   specific span, it only adds "classifier" as a supporting source (so
   "password: hunter2" keeps the label visible and redacts only the value).
   Otherwise it becomes its own finding.
4. Combine scores as 1 - prod(1 - s): agreement between detectors raises
   confidence.
5. Map each character span to a pixel sub-box of the OCR box. Without the
   image we assume evenly spaced characters; with the image we locate the
   actual words from the pixels (important for proportional fonts, where the
   estimate can leave part of a secret visible).
"""
from schema import Box, Detection, Finding, OCRItem

SEVERITY = {"safe": 0, "potentially_sensitive": 1, "sensitive": 2}
SOURCE_PRIORITY = {"regex": 0, "ner": 1, "classifier": 2}
CREDENTIALS = {"password", "access_token", "secret_key", "api_key", "credential"}
SPECIFIC = ("regex", "ner")
# Values with no spaces inside: if any part is a secret, hide all of it.
WHOLE_TOKEN = {"aws_access_key", "aws_secret_key", "github_token", "slack_token", "api_key", "jwt", "bearer_token",
               "password", "access_token", "secret_key", "credential", "connection_string", "email", "high_entropy_secret", "ip_address", "access_code"}
LEFT_STOP, RIGHT_STOP = set(" \t=\"'“”<>(),;[]{}|"), set(" \t\"'“”<>(),;[]{}|")


def span_box(item: OCRItem, start: int, end: int, pad: int = 2) -> Box:
    """Pixel box covering item["text"][start:end].

    Assumes roughly even character widths, which holds well for monospace
    screenshots (terminals, code) and reasonably for proportional fonts.
    A few pixels of padding make sure the redaction fully covers the glyphs.
    """
    x1, y1, x2, y2 = item["box"]
    n = max(len(item["text"]), 1)
    start, end = max(0, start), min(n, end)
    char_w = (x2 - x1) / n
    sx1 = int(round(x1 + start * char_w)) - pad
    sx2 = int(round(x1 + end * char_w)) + pad
    return [max(x1 - pad, sx1), y1 - pad, min(x2 + pad, sx2), y2 + pad]


def _whole_token(text: str, start: int, end: int) -> tuple[int, int]:
    """Grow a span to the edges of its token, so a half-matched secret is never half visible."""
    url = "://" in text[:end]  # ":" separates "password:value" but belongs inside a URL
    while start > 0 and text[start - 1] not in LEFT_STOP and (url or text[start - 1] != ":"):
        start -= 1
    matched = end
    while end < len(text) and text[end] not in RIGHT_STOP:
        end += 1
    while end > matched and text[end - 1] in ".:":  # sentence punctuation, never part of the match itself
        end -= 1
    return start, end


def _is_masked(image, box) -> bool:
    """True if the box shows one repeated glyph ("********"): already hidden, and OCR reads it as noise."""
    import numpy as np
    runs = _ink_runs(image, box, gap=0)
    if len(runs) > 6 and abs((runs[0][1] - runs[0][0]) - (runs[1][1] - runs[1][0])) > 2:
        runs = runs[1:]  # the edge of the "=" or ":" before the value
    if len(runs) < 6:
        return False
    widths = [b - a for a, b in runs]
    if max(widths) - min(widths) > 2:
        return False
    y1, y2 = max(0, box[1]), box[3]
    rows = []
    for a, b in runs:
        crop = image[y1:y2, a:b]
        gray = crop.mean(axis=2) if crop.ndim == 3 else crop.astype(float)
        rows.append(gray.mean(axis=1))
    base = np.mean(rows, axis=0)
    return all(np.abs(r - base).mean() < 8 and np.corrcoef(r, base)[0, 1] > 0.97 for r in rows)


def _ink_runs(image, box, gap: int) -> list[tuple[int, int]]:
    """Horizontal runs of 'ink' (text pixels) inside box, merging gaps <= gap px."""
    import numpy as np
    h_img, w_img = image.shape[:2]
    x1, y1, x2, y2 = max(0, box[0]), max(0, box[1]), min(w_img, box[2]), min(h_img, box[3])
    if x2 - x1 < 2 or y2 - y1 < 2:
        return []
    crop = image[y1:y2, x1:x2]
    gray = crop.mean(axis=2) if crop.ndim == 3 else crop.astype(float)
    bg = np.median(gray)  # background is the most common colour, light or dark
    cols = (np.abs(gray - bg) > 60).any(axis=0)
    runs, start, last = [], None, None
    for x, ink in enumerate(cols):
        if ink:
            if start is None:
                start = x
            elif x - last - 1 > gap:
                runs.append((start, last + 1))
                start = x
            last = x
    if start is not None:
        runs.append((start, last + 1))
    return [(x1 + a, x1 + b) for a, b in runs]


def _word_runs(image, item: OCRItem):
    """Pixel x-ranges of each whitespace-separated word of item["text"], or None.

    Sweeps the gap threshold until the number of ink runs equals the number of
    words in the OCR text, then pairs them up in order.
    """
    words = item["text"].split()
    h = item["box"][3] - item["box"][1]
    for gap in range(max(1, h // 10), max(2, h) + 1):
        runs = _ink_runs(image, item["box"], gap)
        if len(runs) == len(words):
            # Sanity check: pixel width per character should be similar for every word,
            # otherwise the counts matched by coincidence (e.g. OCR merged two words).
            ratios = [(b - a) / len(w) for (a, b), w in zip(runs, words)]
            med = sorted(ratios)[len(ratios) // 2]
            if not all(0.5 * med <= r <= 1.8 * med for r, w in zip(ratios, words) if len(w) >= 3):
                return None
            # Each run should also sit roughly where the even-width estimate puts its word.
            text, pos = item["text"], 0
            x1, x2 = item["box"][0], item["box"][2]
            char_w = (x2 - x1) / max(len(text), 1)
            for (a, b), w in zip(runs, words):
                s = text.index(w, pos)
                pos = s + len(w)
                est_c = x1 + (s + len(w) / 2) * char_w
                if abs((a + b) / 2 - est_c) > max(2.5 * char_w, 0.5 * (b - a)):
                    return None
            return runs
        if len(runs) < len(words):
            return None
    return None


def refined_span_box(image, item: OCRItem, start: int, end: int, pad: int = 3) -> Box:
    """Like span_box, but measures where the words really are in the image.

    Proportional fonts make the even-width estimate drift by several
    characters, which can leave the edge of a secret readable. If the ink runs
    line up with the OCR words we interpolate inside the right word; otherwise
    we snap the estimate outward to the nearest ink-run edges.
    """
    est = span_box(item, start, end, pad=0)
    text = item["text"]
    runs = _word_runs(image, item)
    if runs:
        # char index -> (word index, offset within word)
        spans, pos = [], 0
        for w in text.split():
            s = text.index(w, pos)
            spans.append((s, s + len(w)))
            pos = s + len(w)

        def x_at(ci: int, right: bool) -> int:
            for (ws, we), (rx1, rx2) in zip(spans, runs):
                if ws <= ci <= we and not (right and ci == ws) and not (not right and ci == we):
                    frac = (ci - ws) / max(we - ws, 1)
                    return int(round(rx1 + frac * (rx2 - rx1)))
            # ci falls on a space between words: use the nearest word edge
            if right:
                prev = [r[1] for (ws, we), r in zip(spans, runs) if we <= ci]
                return prev[-1] if prev else est[2]
            nxt = [r[0] for (ws, we), r in zip(spans, runs) if ws >= ci]
            return nxt[0] if nxt else est[0]

        sx1, sx2 = x_at(start, right=False), x_at(end, right=True)
    else:
        h = item["box"][3] - item["box"][1]
        fine = _ink_runs(image, item["box"], gap=max(1, h // 8))
        # Uncertain alignment: widen by ~1.5 characters each side. Over-redacting a
        # little is much better than leaving the first digits of a card readable.
        margin = int(1.5 * (item["box"][2] - item["box"][0]) / max(len(text), 1))
        sx1, sx2 = est[0] - margin, est[2] + margin
        for a, b in fine:  # expand to cover any glyph cluster we cut through
            if a < sx1 < b:
                sx1 = a
            if a < sx2 < b:
                sx2 = b
    x1, y1, x2, y2 = item["box"]
    return [max(x1, sx1) - pad, y1 - pad, min(x2, sx2) + pad, y2 + pad]


def _combine_scores(scores: list[float]) -> float:
    p_miss = 1.0
    for s in scores:
        p_miss *= 1.0 - max(0.0, min(1.0, s))
    return round(1.0 - p_miss, 4)


def _best(dets: list[Detection]) -> Detection:
    """Detection whose label/category should represent the group."""
    return min(
        dets,
        key=lambda d: (-SEVERITY[d["label"]], SOURCE_PRIORITY[d["source"]], -d["score"]),
    )


def _group_spans(dets: list[Detection], gap: int = 1) -> list[list[Detection]]:
    """Union overlapping (or touching, within `gap` chars) spans."""
    groups: list[list[Detection]] = []
    end = -1
    for d in sorted(dets, key=lambda d: (d["start"], d["end"])):
        if groups and d["start"] <= end + gap:
            groups[-1].append(d)
            end = max(end, d["end"])
        else:
            groups.append([d])
            end = d["end"]
    return groups


def merge(items: list[OCRItem], detections: list[Detection], image=None) -> list[Finding]:
    """Pass `image` (BGR array) to get boxes snapped to the real word positions."""
    by_id = {it["id"]: it for it in items}
    per_item: dict[int, list[Detection]] = {}
    for d in detections:
        if d["label"] == "safe" or d["ocr_id"] not in by_id or d["end"] <= d["start"]:
            continue
        per_item.setdefault(d["ocr_id"], []).append(d)

    findings: list[Finding] = []
    for ocr_id in sorted(per_item):
        item = by_id[ocr_id]
        dets = per_item[ocr_id]
        specific = [d for d in dets if d["source"] in SPECIFIC]
        others = [d for d in dets if d["source"] not in SPECIFIC]

        groups = _group_spans(specific)
        # Attach classifier detections to any specific group they overlap.
        leftover = []
        for c in others:
            hits = [g for g in groups
                    if c["start"] < max(d["end"] for d in g) and min(d["start"] for d in g) < c["end"]]
            if hits:
                for g in hits:
                    g.append({**c, "start": min(d["start"] for d in g), "end": max(d["end"] for d in g)})
            else:
                leftover.append(c)
        groups += _group_spans(leftover)

        for g in groups:
            start = min(d["start"] for d in g)
            end = max(d["end"] for d in g)
            best = _best(g)
            if any(d["category"] in WHOLE_TOKEN for d in g):
                start, end = _whole_token(item["text"], start, end)
            # Category from the most specific source; label = most severe in the group.
            cat_src = min(g, key=lambda d: (SOURCE_PRIORITY[d["source"]], -SEVERITY[d["label"]], -d["score"]))
            # Best score per source, then combine across sources.
            per_source: dict[str, float] = {}
            for d in g:
                per_source[d["source"]] = max(per_source.get(d["source"], 0.0), d["score"])
            box = refined_span_box(image, item, start, end) if image is not None else span_box(item, start, end)
            # Only when OCR itself was unsure: never drop a value it could read.
            if (image is not None and cat_src["category"] in CREDENTIALS and item["confidence"] < 0.5
                    and _is_masked(image, box)):
                continue
            findings.append(Finding(
                id=len(findings),
                text=item["text"][start:end],
                box=box,
                category=cat_src["category"],
                label=best["label"],
                score=_combine_scores(list(per_source.values())),
                sources=sorted(per_source, key=SOURCE_PRIORITY.get),
            ))
    return findings
