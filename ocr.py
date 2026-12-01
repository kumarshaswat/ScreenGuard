"""Task 1: OCR — extract text and box locations from a screenshot.

Default engine: Tesseract (via pytesseract). In our evaluation it was both
more accurate on screenshots and ~35x faster on CPU than EasyOCR (see
results/). EasyOCR is still supported. Both run locally. Returns one OCRItem
per text line/phrase.

Set SCREENGUARD_OCR=tesseract or =easyocr to force an engine.
"""
import os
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


def _tesseract(gray, scale) -> list[OCRItem]:
    import pytesseract
    if TESSERACT_CMD:
        pytesseract.pytesseract.tesseract_cmd = TESSERACT_CMD
    data = pytesseract.image_to_data(gray, config="--psm 6 -c preserve_interword_spaces=1",
                                     output_type=pytesseract.Output.DICT)
    # Group words into lines, then split a line where there is a big horizontal gap
    # (e.g. a sender name and a timestamp), like EasyOCR's phrases.
    lines: dict[tuple, list[int]] = {}
    for i, word in enumerate(data["text"]):
        if word.strip() and float(data["conf"][i]) >= 0:
            key = (data["block_num"][i], data["par_num"][i], data["line_num"][i])
            lines.setdefault(key, []).append(i)

    items = []
    for idxs in lines.values():
        idxs.sort(key=lambda i: data["left"][i])
        heights = [data["height"][i] for i in idxs]
        gap_limit = 2.5 * float(np.median(heights))
        chunk = [idxs[0]]
        chunks = []
        for i in idxs[1:]:
            prev = chunk[-1]
            if data["left"][i] - (data["left"][prev] + data["width"][prev]) > gap_limit:
                chunks.append(chunk)
                chunk = [i]
            else:
                chunk.append(i)
        chunks.append(chunk)
        for ch in chunks:
            text = " ".join(data["text"][i] for i in ch)
            x1 = min(data["left"][i] for i in ch)
            y1 = min(data["top"][i] for i in ch)
            x2 = max(data["left"][i] + data["width"][i] for i in ch)
            y2 = max(data["top"][i] + data["height"][i] for i in ch)
            conf = float(np.mean([float(data["conf"][i]) for i in ch])) / 100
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
