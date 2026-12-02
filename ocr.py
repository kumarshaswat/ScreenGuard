"""Task 1: OCR — extract text and box locations from a screenshot.

Default engine: Tesseract, fed through stdin so the unredacted image is never
written to disk (pytesseract would save a temp file). In our evaluation it was both
more accurate on screenshots and ~35x faster on CPU than EasyOCR (see
results/). EasyOCR is still supported. Both run locally. Returns one OCRItem
per text line/phrase.

Set SCREENGUARD_OCR=tesseract or =easyocr to force an engine.
"""
import csv
import os
import re
import subprocess
from functools import lru_cache

import cv2
import numpy as np

from schema import OCRItem

ENGINE = os.environ.get("SCREENGUARD_OCR", "auto")
# Windows installs Tesseract outside PATH; set TESSERACT_CMD or we try the default location.
WIN_DEFAULT = r"C:\Program Files\Tesseract-OCR\tesseract.exe"
TESSERACT_CMD = os.environ.get("TESSERACT_CMD") or (WIN_DEFAULT if os.path.exists(WIN_DEFAULT) else None)


def _preprocess(image: np.ndarray) -> tuple[np.ndarray, float]:
    """Grayscale, invert dark themes (OCR prefers dark text on light), upscale small text."""
    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY) if image.ndim == 3 else image
    if gray.mean() < 110:  # dark mode terminal / editor
        gray = 255 - gray
    scale = 2.0 if gray.shape[1] < 1600 else 1.0
    if scale != 1.0:
        gray = cv2.resize(gray, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC)
    return gray, scale


@lru_cache(maxsize=1)
def _easyocr_reader():
    import easyocr
    return easyocr.Reader(["en"], gpu=False, verbose=False)


def _engine() -> str:
    if ENGINE != "auto":
        return ENGINE
    import shutil
    if TESSERACT_CMD or shutil.which("tesseract"):
        return "tesseract"
    try:
        import easyocr  # noqa: F401
        return "easyocr"
    except ImportError:
        raise RuntimeError("No OCR engine: install Tesseract (brew/apt/choco install tesseract) "
                           "or pip install easyocr")


def _easyocr(gray, scale) -> list[OCRItem]:
    results = _easyocr_reader().readtext(gray, paragraph=False, width_ths=0.7)
    items = []
    for pts, text, conf in results:
        xs = [p[0] for p in pts]
        ys = [p[1] for p in pts]
        box = [int(min(xs) / scale), int(min(ys) / scale), int(max(xs) / scale), int(max(ys) / scale)]
        if text.strip():
            items.append(OCRItem(id=len(items), text=text, box=box, confidence=float(conf)))
    return items


# Part of a token: has a symbol, or mixes letters and digits. A plain word or number is not.
TECH = re.compile(r"[@_=/\\:.+#]|\d[A-Za-z]|[A-Za-z]\d")


def _ink_gap(gray, a, b, cw):
    """Widest blank stretch between two words, in pixels. Tesseract's own word boxes are too
    loose for this: they can overlap or swallow the gap."""
    y1, y2 = min(a["top"], b["top"]), max(a["top"] + a["height"], b["top"] + b["height"])
    box_gap = b["left"] - (a["left"] + a["width"])
    lo = max(0, int(min(a["left"] + a["width"], b["left"]) - 1.2 * cw))
    hi = int(max(a["left"] + a["width"], b["left"]) + 1.2 * cw)
    band = gray[y1:y2, lo:hi].astype(float)
    if band.size == 0:
        return box_gap
    if box_gap < 0:  # overlapping boxes: the split is inside a token
        return 0
    best = run = 0
    for ink in (np.abs(band - np.median(band)) > 50).any(axis=0):
        run = 0 if ink else run + 1
        best = max(best, run)
    return best or box_gap


def _join_split_tokens(gray, lines: list[list[dict]]) -> list[list[dict]]:
    """Undo spaces Tesseract invents inside long tokens ("examp le.org", "admin: pass").

    A real space is about as wide as the other spaces on its line; an invented one is just the
    normal distance between two letters. Two plain words are never joined.
    """
    def tech(w):
        return bool(TECH.search(w["text"].rstrip(".,:;!?)")))

    gaps, plain_all = [], []
    for ws in lines:
        cw = sum(w["width"] for w in ws) / max(1, sum(len(w["text"]) for w in ws))
        row = [_ink_gap(gray, a, b, cw) / max(cw, 1) for a, b in zip(ws, ws[1:])]
        plain = [g for g, a, b in zip(row, ws, ws[1:]) if not tech(a) and not tech(b) and 0.2 < g < 3]
        plain_all += plain
        gaps.append((row, plain))
    typical = float(np.median(plain_all)) if plain_all else 0.8

    out = []
    for ws, (row, plain) in zip(lines, gaps):
        limit = 0.6 * (float(np.median(plain)) if len(plain) >= 2 else typical)
        merged = [dict(ws[0])]
        for gap, w in zip(row, ws[1:]):
            last = merged[-1]
            if gap < limit and (tech(last) or tech(w)) and last["text"][-1] not in ",;":
                right = max(last["left"] + last["width"], w["left"] + w["width"])
                bottom = max(last["top"] + last["height"], w["top"] + w["height"])
                last["text"] += w["text"]
                last["top"] = min(last["top"], w["top"])
                last["width"], last["height"] = right - last["left"], bottom - last["top"]
                last["conf"] = min(last["conf"], w["conf"])
            else:
                merged.append(dict(w))
        out.append(merged)
    return out


def _tesseract(gray, scale) -> list[OCRItem]:
    ok, png = cv2.imencode(".png", gray)
    if not ok:
        raise RuntimeError("could not encode image for OCR")
    proc = subprocess.run(
        [TESSERACT_CMD or "tesseract", "stdin", "stdout", "--psm", "6",
         "-c", "preserve_interword_spaces=1", "tsv"],
        input=png.tobytes(), capture_output=True, timeout=60,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if proc.returncode:
        raise RuntimeError(f"tesseract failed: {proc.stderr.decode(errors='replace').strip()}")
    rows = list(csv.DictReader(proc.stdout.decode("utf-8").splitlines(), delimiter="\t", quoting=csv.QUOTE_NONE))
    # Group words into lines, then split a line where there is a big horizontal gap
    # (e.g. a sender name and a timestamp), like EasyOCR's phrases.
    lines: dict[tuple, list[dict]] = {}
    for r in rows:
        if (r["text"] or "").strip() and float(r["conf"]) >= 0:
            word = {k: int(r[k]) for k in ("left", "top", "width", "height")}
            word.update(text=r["text"], conf=float(r["conf"]))
            lines.setdefault((r["block_num"], r["par_num"], r["line_num"]), []).append(word)
    words = [sorted(ws, key=lambda w: w["left"]) for ws in lines.values()]

    items = []
    for ws in _join_split_tokens(gray, words):
        gap_limit = 2.5 * float(np.median([w["height"] for w in ws]))
        chunks = [[ws[0]]]
        for prev, w in zip(ws, ws[1:]):
            if w["left"] - (prev["left"] + prev["width"]) > gap_limit:
                chunks.append([])
            chunks[-1].append(w)
        for ch in chunks:
            text = " ".join(w["text"] for w in ch)
            x1 = min(w["left"] for w in ch)
            y1 = min(w["top"] for w in ch)
            x2 = max(w["left"] + w["width"] for w in ch)
            y2 = max(w["top"] + w["height"] for w in ch)
            conf = float(np.mean([w["conf"] for w in ch])) / 100
            items.append(OCRItem(id=len(items), text=text,
                                 box=[int(x1 / scale), int(y1 / scale), int(x2 / scale), int(y2 / scale)],
                                 confidence=round(conf, 4)))
    items.sort(key=lambda it: (it["box"][1], it["box"][0]))
    for k, it in enumerate(items):
        it["id"] = k
    return items


def extract_text(image: np.ndarray) -> list[OCRItem]:
    gray, scale = _preprocess(image)
    if _engine() == "easyocr":
        return _easyocr(gray, scale)
    return _tesseract(gray, scale)
