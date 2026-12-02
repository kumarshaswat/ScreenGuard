"""Task 7: background screenshot guard (PySide6).

    python app.py                # run in the system tray / menu bar
    python app.py image.png      # open one image in the editor

Screenshot shortcut -> clipboard image -> analyze in a QThread -> editor opens
only if something is flagged. Unredacted images stay in RAM; only the redacted
result is written to disk and put back on the clipboard.
"""
import queue
import signal
import sys
import time
from datetime import datetime
from pathlib import Path

import cv2
import numpy as np
from PIL import Image, ImageGrab
from PySide6.QtCore import QEasingCurve, QPointF, QPropertyAnimation, QRectF, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QAction, QColor, QCursor, QIcon, QImage, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtWidgets import (QApplication, QFrame, QGraphicsItem, QGraphicsRectItem, QGraphicsScene,
                               QGraphicsView, QHBoxLayout, QLabel, QMenu, QPushButton, QSystemTrayIcon,
                               QVBoxLayout, QWidget)

import pipeline
from redact import redact

SAVE_DIR = Path.home() / "Pictures" / "ScreenGuard"
ARM_SECONDS = 120  # how long after the shortcut we keep waiting for the image
POLL_MS = 300
CLEAN_MS = 5000  # how long "No sensitive information found" stays up
MIN_BOX = 5  # px; smaller drags are treated as stray clicks
PNG_SMALL = [cv2.IMWRITE_PNG_COMPRESSION, 6, cv2.IMWRITE_PNG_FILTER, cv2.IMWRITE_PNG_ALL_FILTERS]
MODES = ("none", "blur", "black")
MODE_NAMES = {"none": "Visible", "blur": "Blur", "black": "Blackout"}
COLORS = {"sensitive": "#ff6b6b", "potentially_sensitive": "#ffb454", "manual": "#64b5f6"}
PANEL, GREEN = "#24262b", "#66bb6a"
STYLE = """
QLabel { color: #f2f3f5; background: transparent; }
QLabel#title { font-size: 17px; font-weight: 600; }
QLabel#sub, QLabel#hint { color: #a6abb5; font-size: 12px; }
QLabel#warning { color: #ffb4a9; font-size: 12px; }
QGraphicsView { background: transparent; border: none; }
QPushButton { font-size: 13px; font-weight: 600; padding: 0 20px; min-height: 36px; border-radius: 18px;
              border: 2px solid transparent; color: #f2f3f5; background: #3a3d45; }
QPushButton:hover { background: #484c56; }
QPushButton:pressed { background: #31343b; }
QPushButton#done { color: #10240f; background: #66bb6a; }
QPushButton#done:hover { background: #7fcb83; }
QPushButton#done:pressed { background: #57a85b; }
QPushButton:focus { border-color: #f2f3f5; }
"""


# ---------------------------------------------------------------- images
def to_bgr(img: Image.Image) -> np.ndarray:
    rgba = img.convert("RGBA")  # macOS window shots have transparent shadows: put them on white
    flat = Image.alpha_composite(Image.new("RGBA", rgba.size, "white"), rgba).convert("RGB")
    return cv2.cvtColor(np.array(flat), cv2.COLOR_RGB2BGR)


def to_qimage(bgr: np.ndarray) -> QImage:
    bgr = np.ascontiguousarray(bgr)
    h, w = bgr.shape[:2]
    return QImage(bgr.data, w, h, 3 * w, QImage.Format.Format_BGR888).copy()


def clipboard_counter() -> int:
    """Number that changes whenever the clipboard does. Reads no clipboard contents."""
    if sys.platform == "darwin":
        from AppKit import NSPasteboard
        return NSPasteboard.generalPasteboard().changeCount()
    if sys.platform == "win32":
        import ctypes
        return ctypes.windll.user32.GetClipboardSequenceNumber()
    raise SystemExit("ScreenGuard supports macOS and Windows.")


def copy_png(png: bytes):
    if sys.platform == "darwin":  # Qt would put an uncompressed TIFF here (20 MB for a 2 MB screenshot)
        from AppKit import NSData, NSPasteboard, NSPasteboardTypePNG
        board = NSPasteboard.generalPasteboard()
        board.clearContents()
        if not board.setData_forType_(NSData.dataWithBytes_length_(png, len(png)), NSPasteboardTypePNG):
            raise OSError("clipboard refused the image")
    else:
        QApplication.clipboard().setImage(QImage.fromData(png))


def clipboard_has_image() -> bool:
    if sys.platform == "darwin":  # Qt's view of the clipboard is stale while in the background
        from AppKit import NSPasteboard
        types = NSPasteboard.generalPasteboard().types() or []
        return "public.png" in types or "public.tiff" in types
    return QApplication.clipboard().mimeData().hasImage()


# ---------------------------------------------------------------- background analysis
class Analyzer(QThread):
    done = Signal(object, object)  # image, result dict
    failed = Signal(str)
    no_image = Signal(bool)  # bool: the user asked for this check

    def __init__(self):
        super().__init__()
        self.jobs = queue.SimpleQueue()

    def run(self):
        try:  # load models now so the first screenshot is fast
            import classifier
            import ner
            ner._nlp()
            ner._nlp(ner.MODEL_2)
            classifier._model()
        except Exception as e:
            self.failed.emit(f"Detection models could not load: {e}")
        while (job := self.jobs.get()) is not None:
            image, asked = job
            try:
                if image is None:
                    grabbed = ImageGrab.grabclipboard()
                    if not isinstance(grabbed, Image.Image):
                        self.no_image.emit(asked)
                        continue
                    image = to_bgr(grabbed)
                    del grabbed
            except Exception as e:
                self.failed.emit(f"Could not read the clipboard, screenshot NOT checked: {e}")
                self.no_image.emit(False)  # ends the job
                continue
            try:
                result = pipeline.analyze_detailed(image)
            except Exception as e:
                result = {"findings": [], "errors": [str(e)]}
            self.done.emit(image, result)
            del job, image, result  # don't keep the last screenshot alive while idle


# ---------------------------------------------------------------- editor
class Box(QGraphicsRectItem):
    """One redaction. Click cycles none -> blur -> blackout; drag moves it."""

    def __init__(self, image, box, label="manual", name="Added by you"):
        x1, y1, x2, y2 = box
        super().__init__(0, 0, x2 - x1, y2 - y1)
        self.image, self.mode, self.color, self.name = image, "black", QColor(COLORS[label]), name
        self.hovered = False
        self.setAcceptHoverEvents(True)
        self.setPos(x1, y1)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFlags(QGraphicsItem.GraphicsItemFlag.ItemIsMovable
                      | QGraphicsItem.GraphicsItemFlag.ItemSendsGeometryChanges)

    def region(self):
        r = self.mapRectToScene(self.rect())
        h, w = self.image.shape[:2]
        # round outward so a fractional position never uncovers a pixel
        return [max(0, int(np.floor(r.left()))), max(0, int(np.floor(r.top()))),
                min(w, int(np.ceil(r.right()))), min(h, int(np.ceil(r.bottom())))]

    def cycle(self):
        self.mode = MODES[(MODES.index(self.mode) + 1) % len(MODES)]
        self.update()

    def itemChange(self, change, value):
        if change == QGraphicsItem.GraphicsItemChange.ItemPositionChange:  # stay inside the image
            h, w = self.image.shape[:2]
            return QPointF(min(max(0, value.x()), max(0, w - self.rect().width())),
                           min(max(0, value.y()), max(0, h - self.rect().height())))
        return super().itemChange(change, value)

    def hoverEnterEvent(self, e):
        self.hovered = True
        self.update()

    def hoverLeaveEvent(self, e):
        self.hovered = False
        self.update()

    def mousePressEvent(self, e):
        self._press = (e.screenPos(), self.pos())
        super().mousePressEvent(e)

    mouseDoubleClickEvent = mousePressEvent  # fast clicks must still cycle

    def mouseReleaseEvent(self, e):
        super().mouseReleaseEvent(e)
        start, pos = self._press
        if (e.screenPos() - start).manhattanLength() < 4:
            self.setPos(pos)
            self.cycle()

    def paint(self, p, option, widget=None):
        x1, y1, x2, y2 = self.region()
        if self.mode != "none" and x2 > x1 and y2 > y1:
            crop = self.image[y1:y2, x1:x2]  # same function as the final output
            preview = redact(crop, [{"box": [0, 0, x2 - x1, y2 - y1]}], self.mode)
            p.drawImage(self.mapRectFromScene(QRectF(x1, y1, x2 - x1, y2 - y1)), to_qimage(preview))
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        if self.mode == "none":
            tint = QColor(self.color)
            tint.setAlpha(70 if self.hovered else 40)
            p.fillRect(self.rect(), tint)
        pen = QPen(self.color, 3 if self.hovered else 1.5,
                   Qt.PenStyle.DashLine if self.mode == "none" else Qt.PenStyle.SolidLine)
        pen.setCosmetic(True)
        p.setPen(pen)
        p.drawRect(self.rect())


class Scene(QGraphicsScene):
    """Dragging on empty space draws a new Box."""

    def __init__(self, image):
        super().__init__()
        self.image, self._start, self._draft = image, None, None
        h, w = image.shape[:2]
        self.setSceneRect(0, 0, w, h)
        self.addPixmap(QPixmap.fromImage(to_qimage(image)))

    def boxes(self):
        return [i for i in self.items() if isinstance(i, Box)]

    def _drag_rect(self, pos):
        return QRectF(self._start, pos).normalized().intersected(self.sceneRect())

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton and not any(isinstance(i, Box) for i in self.items(e.scenePos())):
            self._start = e.scenePos()
            pen = QPen(QColor(COLORS["manual"]), 2, Qt.PenStyle.DashLine)
            pen.setCosmetic(True)
            self._draft = self.addRect(QRectF(), pen)
            return
        super().mousePressEvent(e)

    def mouseMoveEvent(self, e):
        if self._draft:
            self._draft.setRect(self._drag_rect(e.scenePos()))
            return
        super().mouseMoveEvent(e)

    def mouseReleaseEvent(self, e):
        if not self._draft:
            return super().mouseReleaseEvent(e)
        r = self._drag_rect(e.scenePos())
        self.removeItem(self._draft)
        self._draft = self._start = None
        if r.width() >= MIN_BOX and r.height() >= MIN_BOX:
            self.addItem(Box(self.image, [r.left(), r.top(), r.right(), r.bottom()]))


class View(QGraphicsView):
    def fit(self):
        self.fitInView(self.sceneRect(), Qt.AspectRatioMode.KeepAspectRatio)

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self.fit()

    def showEvent(self, e):
        super().showEvent(e)
        self.fit()

    def drawForeground(self, p, rect):
        p.save()
        p.resetTransform()
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        # round the screenshot's corners by painting the panel color over them (display only)
        corners, rounded = QPainterPath(), QPainterPath()
        shot = QRectF(self.mapFromScene(self.sceneRect()).boundingRect())
        corners.addRect(shot.adjusted(-2, -2, 2, 2))
        rounded.addRoundedRect(shot.adjusted(1, 1, -1, -1), 10, 10)
        p.fillPath(corners.subtracted(rounded), QColor(PANEL))

        box = next((b for b in self.scene().boxes() if b.hovered), None)
        if box:  # label pill: what it is and how it is hidden
            text = f"{box.name}  ·  {MODE_NAMES[box.mode]}"
            m = p.fontMetrics()
            w, h = m.horizontalAdvance(text) + 24, m.height() + 10
            at = QRectF(self.mapFromScene(box.sceneBoundingRect()).boundingRect())
            y = at.top() - h - 6
            if y < 4:
                y = at.bottom() + 6
            x = max(4.0, min(at.left(), self.viewport().width() - w - 4.0))
            p.setPen(QPen(box.color, 1))
            p.setBrush(QColor(PANEL))
            p.drawRoundedRect(QRectF(x, y, w, h), h / 2, h / 2)
            p.setPen(QColor("white"))
            p.drawText(QRectF(x, y, w, h), Qt.AlignmentFlag.AlignCenter, text)
        p.restore()


class Header(QWidget):
    def mousePressEvent(self, e):  # the window is frameless, so this is its drag handle
        self.window().windowHandle().startSystemMove()


def pretty(category: str) -> str:
    words = {"aws": "AWS", "api": "API", "ssn": "SSN", "ip": "IP", "jwt": "JWT", "iban": "IBAN", "id": "ID",
             "github": "GitHub"}
    text = " ".join(words.get(w, w) for w in category.split("_"))
    return text[0].upper() + text[1:]


def label(text, name):
    out = QLabel(text)
    out.setObjectName(name)
    return out


class Editor(QWidget):
    accepted = Signal(object)  # redacted image
    closed = Signal(object)

    def __init__(self, image, findings, errors=()):
        super().__init__(None, Qt.WindowType.FramelessWindowHint | Qt.WindowType.WindowStaysOnTopHint)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setWindowTitle("ScreenGuard")
        self.setStyleSheet(STYLE)
        self.image = image
        self.scene = Scene(image)
        for f in findings:
            name = pretty(f["category"])
            self.scene.addItem(Box(image, f["box"], f["label"], name))

        n = len(findings)
        if n:
            title = f"{n} sensitive item{'' if n == 1 else 's'} found"
        else:
            title = "Check incomplete" if errors else "No sensitive information found"
        header = Header()
        head = QVBoxLayout(header)
        head.setContentsMargins(0, 0, 0, 0)
        head.setSpacing(2)
        head.addWidget(label(title, "title"))
        if errors:
            warn = label("Part of the check failed, so look this one over yourself.", "warning")
            warn.setToolTip("\n".join(errors))
            head.addWidget(warn)
        else:
            head.addWidget(label("Review what gets hidden before you share.", "sub"))

        view = View(self.scene)
        view.setFrameShape(QFrame.Shape.NoFrame)
        view.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        view.setViewportUpdateMode(QGraphicsView.ViewportUpdateMode.FullViewportUpdate)
        view.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        view.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        view.setMouseTracking(True)

        hint = label("Click a box to change it  ·  Drag to move it  ·  Drag anywhere else to add one\n"
                     "Use blackout for real secrets. Blur can sometimes be undone.", "hint")
        cancel = QPushButton("Keep original")
        cancel.setShortcut("Esc")
        cancel.clicked.connect(self.close)
        done = QPushButton("Done")
        done.setObjectName("done")
        done.setShortcut("Return")
        done.clicked.connect(self.finish)
        footer = QHBoxLayout()
        footer.setSpacing(10)
        footer.addWidget(hint, 1)
        for button in (cancel, done):
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            footer.addWidget(button)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 18, 22, 18)
        layout.setSpacing(14)
        layout.addWidget(header)
        layout.addWidget(view, 1)
        layout.addLayout(footer)

        self.fade = QPropertyAnimation(self, b"windowOpacity", self)
        self.fade.setDuration(160)
        self.fade.setStartValue(0.0)
        self.fade.setEndValue(1.0)
        self.fade.setEasingCurve(QEasingCurve.Type.OutCubic)

        screen = QApplication.primaryScreen()
        area, dpr = screen.availableGeometry(), screen.devicePixelRatio()
        h, w = image.shape[:2]
        self.resize(int(min(max(w / dpr + 44, 760), area.width() * 0.9)),
                    int(min(max(h / dpr + 170, 340), area.height() * 0.9)))
        self.move(area.center() - self.rect().center())

    def showEvent(self, e):
        super().showEvent(e)
        self.fade.start()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(QPen(QColor(255, 255, 255, 28), 1))
        p.setBrush(QColor(PANEL))
        p.drawRoundedRect(QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5), 24, 24)

    def result(self) -> np.ndarray:
        out = self.image
        for mode in ("blur", "black"):  # blackout last, so it wins where boxes overlap
            out = redact(out, [{"box": b.region()} for b in self.scene.boxes() if b.mode == mode], mode)
        return out

    def finish(self):
        self.accepted.emit(self.result())
        self.close()

    def closeEvent(self, e):
        self.closed.emit(self)
        super().closeEvent(e)


# ---------------------------------------------------------------- status at the bottom of the screen
class Toast(QWidget):
    """"Processing" spinner, then a check mark. Never takes focus or clicks."""

    def __init__(self):
        W, A = Qt.WindowType, Qt.WidgetAttribute
        super().__init__(None, W.Tool | W.FramelessWindowHint | W.WindowStaysOnTopHint
                         | W.WindowDoesNotAcceptFocus | W.WindowTransparentForInput)
        self.setAttribute(A.WA_ShowWithoutActivating)
        self.setAttribute(A.WA_TranslucentBackground)
        self.setAttribute(A.WA_MacAlwaysShowToolWindow)  # macOS hides tool windows of inactive apps
        self.setFixedHeight(52)
        self.clean, self.text, self.angle = False, "", 0
        font = self.font()
        font.setPointSize(14)
        self.setFont(font)
        self.spin = QTimer(self, interval=30, timeout=self.step)
        self.hide_later = QTimer(self, interval=CLEAN_MS, singleShot=True, timeout=self.hide)

    def processing(self):
        self.hide_later.stop()
        self.spin.start()
        self.display("Processing…", False)

    def all_clear(self):
        self.spin.stop()
        self.display("No sensitive information found", True)
        self.hide_later.start()

    def dismiss(self):
        self.spin.stop()
        self.hide_later.stop()
        self.hide()

    def display(self, text, clean):
        self.text, self.clean = text, clean
        self.setFixedWidth(self.fontMetrics().horizontalAdvance(text) + 78)
        screen = QApplication.screenAt(QCursor.pos()) or QApplication.primaryScreen()
        area = screen.availableGeometry()
        self.move(area.center().x() - self.width() // 2, area.bottom() - self.height() - 24)
        self.setAccessibleName(text)
        self.show()
        self.raise_()
        self.update()

    def step(self):
        self.angle = (self.angle - 10) % 360
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(36, 38, 43, 240))
        p.drawRoundedRect(self.rect(), 26, 26)
        p.setBrush(Qt.BrushStyle.NoBrush)
        pen = QPen(QColor(GREEN), 3, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
        p.setPen(pen)
        if self.clean:
            p.drawPolyline([QPointF(22, 27), QPointF(29, 34), QPointF(42, 19)])
        else:
            p.drawArc(QRectF(21, 15, 22, 22), self.angle * 16, 270 * 16)
        p.setPen(QColor("white"))
        p.drawText(self.rect().adjusted(56, 0, 0, 0), Qt.AlignmentFlag.AlignVCenter, self.text)


# ---------------------------------------------------------------- screenshot shortcut
# Only these shortcuts are acted on; other keys are ignored and never stored.
class MacHotkeys:
    """Native event tap on the main run loop. pynput is not used here: it calls a keyboard API
    off the main thread, which makes recent macOS kill the process."""
    DIGITS = {20, 21, 23, 22}  # virtual key codes for 3, 4, 5, 6

    def __init__(self, on_shot):
        import Quartz as Q
        self.Q, self.on_shot = Q, on_shot
        if not Q.CGPreflightListenEventAccess():
            Q.CGRequestListenEventAccess()  # shows the macOS permission prompt
        self.tap = Q.CGEventTapCreate(Q.kCGSessionEventTap, Q.kCGHeadInsertEventTap, Q.kCGEventTapOptionListenOnly,
                                      Q.CGEventMaskBit(Q.kCGEventKeyDown), self.event, None)
        if self.tap:
            self.source = Q.CFMachPortCreateRunLoopSource(None, self.tap, 0)
            Q.CFRunLoopAddSource(Q.CFRunLoopGetMain(), self.source, Q.kCFRunLoopCommonModes)

    def event(self, proxy, kind, event, refcon):
        Q = self.Q
        if kind in (Q.kCGEventTapDisabledByTimeout, Q.kCGEventTapDisabledByUserInput):
            Q.CGEventTapEnable(self.tap, True)
            return event
        want = Q.kCGEventFlagMaskCommand | Q.kCGEventFlagMaskShift
        if (Q.CGEventGetFlags(event) & want == want
                and Q.CGEventGetIntegerValueField(event, Q.kCGKeyboardEventKeycode) in self.DIGITS):
            self.on_shot()
        return event

    def working(self):
        return bool(self.tap) and self.Q.CGPreflightListenEventAccess()

    def stop(self):
        if self.tap:
            self.Q.CGEventTapEnable(self.tap, False)


class WinHotkeys:
    def __init__(self, on_shot):
        from pynput import keyboard
        self.kb, self.on_shot, self.held = keyboard, on_shot, set()
        self.listener = keyboard.Listener(on_press=self.press, on_release=self.release)
        self.listener.start()

    def modifier(self, key):
        k = self.kb.Key
        for name in ("cmd", "shift"):  # pynput calls the Windows key "cmd"
            if key in (getattr(k, name), getattr(k, name + "_l"), getattr(k, name + "_r")):
                return name

    def press(self, key):
        if mod := self.modifier(key):
            self.held.add(mod)
        elif key == self.kb.Key.print_screen or (
                self.held >= {"cmd", "shift"} and getattr(key, "vk", None) == 0x53):
            self.on_shot()

    def release(self, key):
        self.held.discard(self.modifier(key))

    def working(self):
        return self.listener.is_alive()

    def stop(self):
        self.listener.stop()


# ---------------------------------------------------------------- app
class Guard(QWidget):
    """Invisible controller: tray icon, clipboard watcher, editors."""
    shot = Signal()  # emitted from the hotkey thread

    def __init__(self, tray=True):
        super().__init__()
        self.editors, self.armed_until, self.always_open = [], 0.0, False
        self.toast, self.pending = Toast(), 0
        self.counter = clipboard_counter()
        self.analyzer = Analyzer()
        self.analyzer.done.connect(self.analyzed)
        self.analyzer.failed.connect(self.warn)
        self.analyzer.no_image.connect(self.no_image)
        self.analyzer.start()
        self.shot.connect(self.arm)
        self.hotkeys = self.tray = None
        if tray:
            self.make_tray()
            try:
                self.hotkeys = (MacHotkeys if sys.platform == "darwin" else WinHotkeys)(self.shot.emit)
            except Exception as e:
                print(f"[app] shortcut listener unavailable: {e}")
            QTimer.singleShot(1500, self.report_start)
            self.timer = QTimer(self, interval=POLL_MS, timeout=self.poll)
            self.timer.start()

    def make_tray(self):
        pm = QPixmap(64, 64)
        pm.fill(Qt.GlobalColor.transparent)
        p = QPainter(pm)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setBrush(QColor("#2e7d32"))
        p.setPen(Qt.PenStyle.NoPen)
        p.drawRoundedRect(4, 4, 56, 56, 14, 14)
        p.setBrush(QColor("white"))
        p.drawRect(16, 27, 32, 10)
        p.end()
        self.menu = QMenu()
        check = QAction("Check clipboard now", self, triggered=lambda: self.check(asked=True))
        leave = QAction("Quit ScreenGuard", self, triggered=QApplication.quit)
        self.menu.addActions([check, leave])
        self.tray = QSystemTrayIcon(QIcon(pm), self)
        self.tray.setToolTip("ScreenGuard")
        self.tray.setContextMenu(self.menu)
        self.tray.show()

    def report_start(self):
        if not self.hotkeys or not self.hotkeys.working():
            self.warn("No permission to see screenshot shortcuts, so every copied image will be checked instead. "
                      "On macOS: System Settings → Privacy & Security → Input Monitoring.")
        if sys.platform == "darwin":
            from Foundation import NSUserDefaults
            prefs = NSUserDefaults.standardUserDefaults().persistentDomainForName_("com.apple.screencapture") or {}
            if prefs.get("target") != "clipboard":
                self.warn("macOS saves screenshots to files, which ScreenGuard can't see. Press Cmd+Shift+5 → "
                          "Options → Clipboard, or hold Control when you take one.")

    def warn(self, text):
        print(f"[ScreenGuard] {text}")
        if self.tray:
            self.tray.showMessage("ScreenGuard", text, QSystemTrayIcon.MessageIcon.Warning, 8000)

    def arm(self):
        self.armed_until = time.monotonic() + ARM_SECONDS

    def poll(self):
        now = clipboard_counter()
        if now == self.counter:
            return
        self.counter = now
        listening = self.hotkeys and self.hotkeys.working()
        if listening and time.monotonic() > self.armed_until:
            return  # an ordinary copy, not a screenshot
        if not clipboard_has_image():
            return  # stay armed: the screenshot may still be coming
        self.armed_until = 0.0
        self.check()

    def check(self, image=None, asked=False):
        self.pending += 1
        self.toast.processing()
        self.analyzer.jobs.put((image, asked))

    def job_done(self, clean=False):
        self.pending -= 1
        if self.pending:
            return  # another screenshot is still being checked
        if clean:
            self.toast.all_clear()
        else:
            self.toast.dismiss()

    def no_image(self, asked):
        self.job_done()
        if asked:
            self.warn("There is no image on the clipboard.")

    def analyzed(self, image, result):
        flagged = bool(result["findings"] or result["errors"])  # a failed check must not look like a clean one
        self.job_done(clean=not flagged)
        if flagged or self.always_open:
            self.open_editor(image, result["findings"], result["errors"])

    def open_editor(self, image, findings, errors):
        ed = Editor(image, findings, errors)
        ed.accepted.connect(self.finish)
        ed.closed.connect(self.editors.remove)
        self.editors.append(ed)
        ed.show()
        ed.raise_()
        ed.activateWindow()

    def finish(self, image):
        png = cv2.imencode(".png", image, PNG_SMALL)[1].tobytes()
        try:  # copy first, so a full disk can't leave the original on the clipboard
            copy_png(png)
        except Exception as e:
            self.warn(f"Could not copy the redacted image, the original may still be on the clipboard: {e}")
        self.counter = clipboard_counter()  # don't re-check our own image
        path = SAVE_DIR / f"ScreenGuard {datetime.now():%Y-%m-%d %H.%M.%S.%f}.png"
        try:
            SAVE_DIR.mkdir(parents=True, exist_ok=True)
            path.write_bytes(png)
        except OSError as e:
            self.warn(f"The redacted image could not be saved to {SAVE_DIR}: {e}")

    def shutdown(self):
        if self.hotkeys:
            self.hotkeys.stop()
        self.analyzer.jobs.put(None)
        self.analyzer.wait()


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("ScreenGuard")
    signal.signal(signal.SIGINT, signal.SIG_DFL)  # Ctrl+C in the terminal quits
    if len(sys.argv) > 1:
        image = cv2.imread(sys.argv[1])
        if image is None:
            raise SystemExit(f"Could not read {sys.argv[1]}")
        guard = Guard(tray=False)
        guard.always_open = True
        guard.check(image)
    else:
        app.setQuitOnLastWindowClosed(False)
        guard = Guard()
        if sys.platform == "darwin":  # menu bar only, no Dock icon
            from AppKit import NSApp
            NSApp.setActivationPolicy_(1)
    app.aboutToQuit.connect(guard.shutdown)
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
