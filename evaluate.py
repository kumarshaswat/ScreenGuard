"""Task 9: evaluate ScreenGuard on annotated screenshots.

    python evaluate.py                    # all data/*.json annotations
    python evaluate.py --ocr tesseract    # force an OCR engine
    python evaluate.py --examples         # also save highlighted/redacted images

Annotation format (data/<name>.json, written by data/make_synthetic.py or by hand):
    {"image": "x.png", "type": "chat",
     "regions": [{"text": "...", "box": [x1,y1,x2,y2], "category": "email", "label": "sensitive"}]}

Metrics
- Region recall: a ground-truth region counts as detected if predicted boxes
  cover >= 50% of its area. "Fully redacted" uses >= 90% (nothing readable left),
  which is the number that matters for security.
- Finding precision: a predicted finding is a true positive if >= 30% of its
  area lies on ground-truth regions.
- F1 from the two above.
- False-positive rate: share of non-sensitive OCR lines (lines that touch no
  ground-truth region) that get flagged.
- Latency: seconds per image for each pipeline stage (CPU).
- Ablation: the same metrics for regex only, regex+NER, and all detectors,
  reusing one OCR pass per image so only the detectors differ.
"""
import argparse
import json
import os
import statistics
import time
from pathlib import Path

import cv2
import numpy as np

ROOT = Path(__file__).resolve().parent
CONFIGS = {
    "regex": ("regex",),
    "regex+ner": ("regex", "ner"),
    "regex+ner+classifier": ("regex", "ner", "classifier"),
}


def area(b):
    return max(0, b[2] - b[0]) * max(0, b[3] - b[1])


def inter(a, b):
    return area([max(a[0], b[0]), max(a[1], b[1]), min(a[2], b[2]), min(a[3], b[3])])


def coverage(target, boxes, shape):
    """Fraction of `target` box area covered by the union of `boxes`."""
    x1, y1, x2, y2 = target
    if area(target) == 0:
        return 0.0
    mask = np.zeros(shape[:2], dtype=bool)
    for b in boxes:
        mask[max(0, b[1]):max(0, b[3]), max(0, b[0]):max(0, b[2])] = True
    return float(mask[y1:y2, x1:x2].mean())


def score_image(gt, findings, items, shape):
    pred_boxes = [f["box"] for f in findings]
    gt_boxes = [r["box"] for r in gt]
    cov = [coverage(b, pred_boxes, shape) for b in gt_boxes]
    detected = [c >= 0.5 for c in cov]
    full = [c >= 0.9 for c in cov]
    tp_pred = [sum(inter(f["box"], g) for g in gt_boxes) / max(area(f["box"]), 1) >= 0.3 for f in findings]
    negatives = [it for it in items if not any(inter(it["box"], g) > 0 for g in gt_boxes)]
    fp_items = [it for it in negatives if any(inter(it["box"], p) > 0.3 * area(it["box"]) for p in pred_boxes)]
    return {
        "gt": len(gt), "detected": sum(detected), "fully_redacted": sum(full),
        "preds": len(findings), "tp_preds": sum(tp_pred),
        "negatives": len(negatives), "fp_items": len(fp_items),
        "missed": [r["text"] for r, d in zip(gt, detected) if not d],
        "false_positives": [f["text"] for f, ok in zip(findings, tp_pred) if not ok],
        "per_category": [(r["category"], d) for r, d in zip(gt, detected)],
    }


def summarize(rows):
    g = lambda k: sum(r[k] for r in rows)  # noqa: E731
    precision = g("tp_preds") / g("preds") if g("preds") else 1.0
    recall = g("detected") / g("gt") if g("gt") else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3),
        "fully_redacted_rate": round(g("fully_redacted") / g("gt"), 3) if g("gt") else 1.0,
        "false_positive_rate": round(g("fp_items") / g("negatives"), 3) if g("negatives") else 0.0,
        "gt_regions": g("gt"), "findings": g("preds"),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(ROOT / "data"))
    ap.add_argument("--ocr", choices=["auto", "easyocr", "tesseract"], default=None)
    ap.add_argument("--examples", action="store_true", help="save highlighted + redacted images to results/")
    ap.add_argument("--out", default=str(ROOT / "results"))
    args = ap.parse_args()
    if args.ocr:
        os.environ["SCREENGUARD_OCR"] = args.ocr

    import ocr  # imported after the env var is set
    import pipeline
    import redact

    out = Path(args.out)
    out.mkdir(exist_ok=True)
    annotations = sorted(Path(args.data).glob("*.json"))
    if not annotations:
        raise SystemExit(f"No annotations in {args.data}")

    # Warm up models so the first image's latency isn't model loading.
    warm = cv2.imread(str(Path(args.data) / json.loads(annotations[0].read_text())["image"]))
    pipeline.analyze_detailed(warm)

    rows = {c: [] for c in CONFIGS}
    timings, per_image = [], []
    for ann_path in annotations:
        ann = json.loads(ann_path.read_text())
        img = cv2.imread(str(Path(args.data) / ann["image"]))
        t = time.perf_counter()
        items = ocr.extract_text(img)
        ocr_time = time.perf_counter() - t
        for cfg, dets in CONFIGS.items():
            res = pipeline.analyze_detailed(img, detectors=dets, items=items)
            r = score_image(ann["regions"], res["findings"], items, img.shape)
            r["image"] = ann["image"]
            r["type"] = ann.get("type", "")
            rows[cfg].append(r)
            if cfg == "regex+ner+classifier":
                tm = dict(res["timings"])
                tm["ocr"] = ocr_time
                tm["total"] = ocr_time + sum(v for k, v in tm.items() if k not in ("ocr", "total"))
                timings.append(tm)
                per_image.append(r)
                if args.examples:
                    ex = out / "examples"
                    ex.mkdir(exist_ok=True)
                    stem = Path(ann["image"]).stem
                    cv2.imwrite(str(ex / f"{stem}_highlight.png"), redact.highlight(img, res["findings"]))
                    cv2.imwrite(str(ex / f"{stem}_redacted.png"), redact.redact(img, res["findings"]))

    summary = {cfg: summarize(r) for cfg, r in rows.items()}
    stages = ["ocr", "regex", "ner", "classifier", "merge", "total"]
    latency = {s: {"mean": round(statistics.mean(t[s] for t in timings), 3),
                   "median": round(statistics.median(t[s] for t in timings), 3)} for s in stages}
    cats = {}
    for cat, d in (x for r in per_image for x in r["per_category"]):
        c = cats.setdefault(cat, [0, 0])
        c[0] += d
        c[1] += 1
    safe_imgs = [r for r in per_image if r["gt"] == 0]

    engine = ocr._engine()
    report = {"ocr_engine": engine, "images": len(annotations), "summary": summary, "latency_seconds": latency,
              "recall_by_category": {k: f"{v[0]}/{v[1]}" for k, v in sorted(cats.items())},
              "safe_images_with_any_finding": f"{sum(r['preds'] > 0 for r in safe_imgs)}/{len(safe_imgs)}",
              "per_image": [{k: r[k] for k in ("image", "type", "gt", "detected", "fully_redacted", "preds",
                                              "tp_preds", "missed", "false_positives")} for r in per_image]}
    (out / f"metrics_{engine}.json").write_text(json.dumps(report, indent=2))

    # Readable table for the report.
    lines = [f"# ScreenGuard evaluation ({len(annotations)} screenshots, OCR: {engine})", "",
             "| Detectors | Precision | Recall | F1 | Fully redacted | FP rate (lines) |", "|---|---|---|---|---|---|"]
    for cfg, s in summary.items():
        lines.append(f"| {cfg} | {s['precision']:.2f} | {s['recall']:.2f} | {s['f1']:.2f} | "
                     f"{s['fully_redacted_rate']:.2f} | {s['false_positive_rate']:.3f} |")
    lines += ["", "| Stage | Mean s/image | Median |", "|---|---|---|"]
    lines += [f"| {s} | {latency[s]['mean']:.3f} | {latency[s]['median']:.3f} |" for s in stages]
    lines += ["", "| Category | Detected |", "|---|---|"]
    lines += [f"| {k} | {v[0]}/{v[1]} |" for k, v in sorted(cats.items())]
    lines += ["", f"Safe screenshots with any finding: {report['safe_images_with_any_finding']}", "",
              "| Image | Type | Detected | Fully redacted | Missed | False positives |", "|---|---|---|---|---|---|"]
    for r in per_image:
        lines.append(f"| {r['image']} | {r['type']} | {r['detected']}/{r['gt']} | {r['fully_redacted']}/{r['gt']} | "
                     f"{'; '.join(r['missed']) or '-'} | {'; '.join(r['false_positives']) or '-'} |")
    md = "\n".join(lines)
    (out / f"metrics_{engine}.md").write_text(md + "\n")
    print(md)


if __name__ == "__main__":
    main()
