# ScreenGuard

Detects and redacts sensitive information in screenshots before they are shared.
AI + Cybersecurity course project.

    screenshot -> OCR -> regex + NER + classifier -> merge -> popup editor (only if flagged) -> redacted copy

## Getting started (Python 3.12)

**1. Install the Tesseract OCR program**

- macOS: `brew install tesseract`
- Windows: installer from https://github.com/UB-Mannheim/tesseract/wiki. The default install path is found
  automatically, or set `TESSERACT_CMD` to the full path of `tesseract.exe`.

**2. Install the Python packages and language models** (from the repo folder)

    python3.12 -m venv .venv
    source .venv/bin/activate        # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    python -m spacy download en_core_web_sm
    python -m spacy download en_core_web_md

**3. Send screenshots to the clipboard**

- macOS: press Cmd+Shift+5, click **Options**, choose **Clipboard**. (Or hold Control with any screenshot
  shortcut.) By default macOS saves screenshots to files, which ScreenGuard can't see.
- Windows: Win+Shift+S or Print Screen already use the clipboard.

**4. Start ScreenGuard**

    python app.py

A green icon appears in the menu bar (macOS) or system tray (Windows). Leave the terminal open; Ctrl+C or
**Quit ScreenGuard** in the icon's menu stops it.

On macOS, the first start asks for **Input Monitoring** permission so ScreenGuard can see the screenshot
shortcut. Allow your terminal app under System Settings → Privacy & Security → Input Monitoring, then quit and
restart ScreenGuard. Without it, every image copied to the clipboard is checked instead.

**5. Take a screenshot**

- "Processing…" appears at the bottom of the screen while it checks (about 1-3 s).
- **Nothing found:** it changes to "No sensitive information found" and disappears after 5 seconds.
- **Something found:** the editor opens with a box over each item, blacked out to start.
  - Click a box to cycle **visible → blur → blackout**. Hover to see what it is.
  - Drag a box to move it, or drag on empty space to add your own.
  - **Done** (or Enter) puts the redacted PNG on the clipboard, ready to paste, and saves a copy in
    `Pictures/ScreenGuard`. **Keep original** (or Esc) closes without changes.

The unredacted screenshot is only kept in memory. Use blackout for real secrets: blurred text can sometimes be
recovered.

**If no popup appears:** click **Check clipboard now** in the icon's menu. To demo without taking a
screenshot, open an image in the editor directly:

    python app.py data/sahas_03.png

## Developer commands

    python test_detect.py                        # detection checks
    python test_app.py                           # editor and app checks (no screen needed)
    python pipeline.py data/sahas_04.png         # print OCR text + findings for one image
    python evaluate.py --examples                # metrics on data/ (+ redacted examples in results/)
    python evaluate.py --data data/heldout --out results/heldout   # held-out set
    python data/make_synthetic.py [--heldout]    # regenerate synthetic screenshots
    python classifier.py                         # retrain the line classifier, print CV accuracy

Set `SCREENGUARD_OCR=easyocr` to use EasyOCR instead of Tesseract.

## How it works

1. **OCR** (`ocr.py`): grayscale, invert dark themes, upscale small images 2x, then Tesseract (fed through
   stdin, so nothing is written to disk). Spaces OCR invents inside tokens ("examp le.com") are removed by
   measuring the pixel gap. Words are grouped into lines, split at large horizontal gaps.
2. **Detectors** each return character spans inside OCR lines:
   - `regex_detector.py`: provider keys (AWS, GitHub, Slack, Stripe, Google, OpenAI), JWTs, private keys,
     connection strings, `KEY=value` / `password is ...` credentials (named by kind: API key, token, ...),
     emails, phones, SSNs, credit cards (Luhn-checked), card expiry, CVV, PINs and access codes, bank and
     routing numbers, IBANs, IDs and licenses, DOBs, IPv4/IPv6, recovery phrases, salary.
   - `ner.py`: spaCy on the whole screenshot's text rebuilt in reading order, mapped back to OCR lines.
     A person needs two models to agree (`en_core_web_sm` + `en_core_web_md`) or a cue ("Name:", "Hi,").
     Organizations and places need a cue ("Company:", "Ships to"). Patterns for addresses, city + ZIP, chat senders
     ("Maria Gonzalez 10:42 AM") and greetings ("Hi, Alex").
   - `classifier.py`: char n-gram TF-IDF + logistic regression line classifier trained on a synthetic
     template corpus, plus a Shannon-entropy detector for random-looking tokens. Only flags lines that contain a value;
     skips UUIDs and hashes.
3. **Merge** (`merge.py`): unions overlapping spans, keeps the most severe label and most specific
   category, combines scores, and maps spans to pixel boxes. Boxes are snapped to word positions measured
   from the image, so proportional fonts don't leave the edge of a secret readable. If part of a secret,
   email or URL matches, the whole token is hidden.
4. **Redact** (`redact.py`): solid black by default; blur/pixelate are offered but flagged as not secure.
5. **App** (`app.py`): PySide6 tray app. Watches the screenshot shortcut (native event tap on macOS, pynput
   on Windows), reads the clipboard image, runs steps 1-4 in a background thread, and opens the editor only
   if something is flagged or a check fails.

## Results (Tesseract, CPU)

Dev set: 10 synthetic screenshots in `data/` (7 with secrets, 3 clean). The rules were tuned on these,
so the scores are optimistic. Held-out set: 6 screenshots in `data/heldout/` with different fonts, sizes
and content.

| Set | Detectors | Precision | Recall | F1 | Fully redacted | FP rate |
|---|---|---|---|---|---|---|
| Dev | regex | 1.00 | 0.73 | 0.85 | 0.73 | 0.000 |
| Dev | regex+ner | 1.00 | 1.00 | 1.00 | 1.00 | 0.000 |
| Dev | all | 1.00 | 1.00 | 1.00 | 1.00 | 0.000 |
| Held-out | regex | 1.00 | 0.67 | 0.80 | 0.67 | 0.000 |
| Held-out | regex+ner | 1.00 | 1.00 | 1.00 | 1.00 | 0.000 |
| Held-out | all | 1.00 | 1.00 | 1.00 | 1.00 | 0.000 |

Measured on macOS, Tesseract 5.5. The held-out mistakes were known when the filters and newer rules were added,
so the held-out set is no longer independent; `results/` still has the earlier run.

About 0.2 s for these small images and 2-3 s for a full Retina window, almost all of it OCR. EasyOCR on the dev set: F1 0.88 at ~10 s per image.
Full tables, per-image misses and false positives: `results/`.

## Tasks

| # | Task | File | Owner |
|---|------|------|-------|
| 1 | OCR | `ocr.py` | Huy |
| 2 | Redaction | `redact.py` | Huy |
| 3 | Regex detection | `regex_detector.py` | Mohammad |
| 4 | NER model | `ner.py` | Sahas |
| 5 | Text classifier | `classifier.py` | Mohammad |
| 6 | Merging | `merge.py` | Sahas |
| 7 | Desktop app + connecting parts | `app.py`, `pipeline.py` | Shaz |
| 8 | Test dataset | `data/` | everyone (Sahas: `sahas_*`) |
| 9 | Evaluation | `evaluate.py` | Sahas |

## Functions to write

Use these names so the parts fit together. Types are in `schema.py`; images are BGR NumPy arrays (OpenCV).

| File | Function |
|------|----------|
| `ocr.py` | `extract_text(image) -> list[OCRItem]` |
| `regex_detector.py`, `ner.py`, `classifier.py` | `detect(items: list[OCRItem]) -> list[Detection]` |
| `merge.py` | `merge(items: list[OCRItem], detections: list[Detection], image=None) -> list[Finding]` |
| `redact.py` | `highlight(image, findings: list[Finding]) -> image` and `redact(image, findings: list[Finding]) -> image` |
| `pipeline.py` | `analyze(image) -> list[Finding]` |

## Working together

- Work on a branch, then open a pull request.
- Ask the group before changing `schema.py`.
- Fake data only: never commit real secrets or personal info. GitHub may block realistic fake API keys.
- Run everything locally: never send screenshots or their text to an outside API.

## Adding test screenshots

Put `yourname_01.png` in `data/` with a `yourname_01.json` next to it listing the sensitive regions
(see `data/sahas_01.json` for the format: text, pixel box, category, label). `evaluate.py` picks up
every annotation automatically.
