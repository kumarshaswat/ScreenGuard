"""Task 2: draw highlights or redact flagged boxes.

Default redaction is a solid black box. Blur and pixelate are offered for
looks, but they are NOT secure for secrets: blurred/pixelated text can often
be recovered, so the app labels them as cosmetic.
"""
import cv2
import numpy as np

from schema import Finding

COLORS = {"sensitive": (40, 40, 230), "potentially_sensitive": (0, 165, 255)}  # BGR: red, orange


def _clip(box, shape):
    h, w = shape[:2]
    x1, y1, x2, y2 = box
    return max(0, x1), max(0, y1), min(w, x2), min(h, y2)


def highlight(image: np.ndarray, findings: list[Finding], show_ids: bool = True) -> np.ndarray:
    out = image.copy()
    overlay = image.copy()
    for f in findings:
        x1, y1, x2, y2 = _clip(f["box"], image.shape)
        color = COLORS.get(f["label"], (200, 200, 200))
        cv2.rectangle(overlay, (x1, y1), (x2, y2), color, -1)
        cv2.rectangle(out, (x1, y1), (x2, y2), color, 2)
    out = cv2.addWeighted(overlay, 0.25, out, 0.75, 0)
    if show_ids:
        for f in findings:
            x1, y1, _, _ = _clip(f["box"], image.shape)
            label = str(f["id"])
            (tw, th), _ = cv2.getTextSize(label, cv2.FONT_HERSHEY_SIMPLEX, 0.45, 1)
            ty = max(th + 2, y1)
            cv2.rectangle(out, (x1, ty - th - 4), (x1 + tw + 4, ty), COLORS.get(f["label"], (200, 200, 200)), -1)
            cv2.putText(out, label, (x1 + 2, ty - 3), cv2.FONT_HERSHEY_SIMPLEX, 0.45, (255, 255, 255), 1, cv2.LINE_AA)
    return out


def redact(image: np.ndarray, findings: list[Finding], method: str = "black") -> np.ndarray:
    """method: "black" (secure, default), "blur" or "pixelate" (cosmetic only)."""
    out = image.copy()
    for f in findings:
        x1, y1, x2, y2 = _clip(f["box"], image.shape)
        if x2 <= x1 or y2 <= y1:
            continue
        roi = out[y1:y2, x1:x2]
        if method == "blur":
            k = max(15, ((y2 - y1) // 2) * 2 + 1)
            out[y1:y2, x1:x2] = cv2.GaussianBlur(roi, (k, k), 0)
        elif method == "pixelate":
            small = cv2.resize(roi, (max(1, (x2 - x1) // 12), max(1, (y2 - y1) // 12)), interpolation=cv2.INTER_LINEAR)
            out[y1:y2, x1:x2] = cv2.resize(small, (x2 - x1, y2 - y1), interpolation=cv2.INTER_NEAREST)
        else:
            out[y1:y2, x1:x2] = 0
    return out
