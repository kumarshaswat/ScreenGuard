"""Run: python test_app.py   (no display or Tesseract needed)"""
import os
os.environ["QT_QPA_PLATFORM"] = "offscreen"

import numpy as np
from PIL import Image
from PySide6.QtCore import QPoint, QPointF, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

import app
import pipeline

qt = QApplication([])
rng = np.random.default_rng(0)
image = rng.integers(60, 255, (200, 600, 3), dtype=np.uint8)
finding = {"box": [100, 50, 200, 80], "label": "sensitive", "category": "password", "score": 0.9}
ed = app.Editor(image, [finding])
ed.show()
qt.processEvents()
view, box = ed.findChild(app.View), ed.scene.boxes()[0]
at = lambda x, y: view.mapFromScene(QPointF(x, y))  # noqa: E731
click = lambda p: QTest.mouseClick(view.viewport(), Qt.MouseButton.LeftButton, pos=p)  # noqa: E731


def drag(a, b):
    QTest.mousePress(view.viewport(), Qt.MouseButton.LeftButton, pos=a)
    QTest.mouseMove(view.viewport(), (a + b) / 2)
    QTest.mouseMove(view.viewport(), b)
    QTest.mouseRelease(view.viewport(), Qt.MouseButton.LeftButton, pos=b)


# flagged boxes start blacked out; everything else is untouched
out = ed.result()
assert (out[50:80, 100:200] == 0).all()
mask = np.ones(image.shape[:2], bool)
mask[50:80, 100:200] = False
assert (out[mask] == image[mask]).all()

# fast clicks cycle blackout -> none -> blur -> blackout
seen = []
for _ in range(3):
    click(at(150, 65))
    seen.append(box.mode)
assert seen == ["none", "blur", "black"], seen
box.mode = "none"
assert (ed.result() == image).all()
box.mode = "blur"
assert not (ed.result()[50:80, 100:200] == image[50:80, 100:200]).all()
box.mode = "black"

# drag on empty space adds a box, a stray click does not
drag(at(300, 100), at(400, 150))
assert len(ed.scene.boxes()) == 2
assert (ed.result()[105:145, 305:395] == 0).all()
click(at(500, 20))
assert len(ed.scene.boxes()) == 2

# dragging a box moves it without changing its mode, and it stays inside the image
drag(at(150, 65), at(150, 120))
assert box.mode == "black" and box.pos().y() > 90, (box.mode, box.pos())
box.setPos(5000, -50)
assert box.region()[1] == 0 and box.region()[2] == 600

# transparent screenshots land on white
assert (app.to_bgr(Image.new("RGBA", (4, 4), (0, 0, 0, 0))) == 255).all()

# status: spinner while checking, check mark only for a clean result, hidden otherwise
app.clipboard_counter, app.CLEAN_MS = (lambda: 0), 50
app.Analyzer.start = lambda self: None
guard = app.Guard(tray=False)
guard.open_editor = lambda *a: None
toast, ok = guard.toast, {"findings": [], "errors": []}
toast.hide_later.setInterval(50)
guard.check(image)
assert toast.isVisible() and not toast.clean
guard.check(image)
guard.analyzed(image, ok)
assert not toast.clean  # second screenshot still running
guard.analyzed(image, ok)
assert toast.isVisible() and toast.clean
QTest.qWait(150)
assert not toast.isVisible()
for bad in ({"findings": [finding], "errors": []}, {"findings": [], "errors": ["ocr broke"]}):
    guard.check(image)
    guard.analyzed(image, bad)
    assert not toast.isVisible()
guard.check(image)
guard.no_image(False)
assert not toast.isVisible() and guard.pending == 0

# a crashing detector is reported, not treated as "nothing found"
class Broken:
    def detect(self, items):
        raise RuntimeError("boom")
pipeline.DETECTORS["regex"] = Broken()
item = {"id": 0, "text": "x", "box": [0, 0, 9, 9], "confidence": 1.0}
assert pipeline.analyze_detailed(image, detectors=("regex",), items=[item])["errors"]

print("ok")
