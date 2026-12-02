"""Task 7 (part): connect OCR -> detectors -> merge.

    from pipeline import analyze
    findings = analyze(cv2.imread("data/sahas_01.png"))

`analyze_detailed` also returns OCR items, raw detections and per-stage
timings, which the app and evaluate.py use.
"""
import time

import numpy as np

import classifier
import merge
import ner
import ocr
import regex_detector
from schema import Finding

DETECTORS = {"regex": regex_detector, "ner": ner, "classifier": classifier}


def analyze_detailed(image: np.ndarray, detectors=("regex", "ner", "classifier"), items=None) -> dict:
    timings = {}
    t0 = time.perf_counter()
    if items is None:
        items = ocr.extract_text(image)
    timings["ocr"] = time.perf_counter() - t0

    detections, errors = [], []
    for name in detectors:
        t = time.perf_counter()
        try:
            detections += DETECTORS[name].detect(items)
        except Exception as e:  # one broken detector should not kill the demo
            print(f"[pipeline] {name} failed: {e}")
            errors.append(f"{name}: {e}")  # reported, so a failed check never looks like a clean one
        timings[name] = time.perf_counter() - t

    t = time.perf_counter()
    findings = merge.merge(items, detections, image=image)
    timings["merge"] = time.perf_counter() - t
    timings["total"] = time.perf_counter() - t0
    return {"items": items, "detections": detections, "findings": findings, "timings": timings,
            "errors": errors}


def analyze(image: np.ndarray) -> list[Finding]:
    return analyze_detailed(image)["findings"]


if __name__ == "__main__":
    import sys

    import cv2
    res = analyze_detailed(cv2.imread(sys.argv[1]))
    for it in res["items"]:
        print(f"OCR {it['id']:>2} {it['confidence']:.2f} {it['text']}")
    print()
    for f in res["findings"]:
        print(f"[{f['label']:<21}] {f['category']:<20} {'+'.join(f['sources']):<22} {f['score']:.2f}  {f['text']}")
    print({k: round(v, 3) for k, v in res["timings"].items()})
