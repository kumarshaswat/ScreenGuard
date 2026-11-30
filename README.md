# ScreenGuard

Detects and redacts sensitive information in screenshots before they are shared.
AI + Cybersecurity course project.

    screenshot -> OCR -> regex + NER + classifier -> merge -> highlight/redact -> download

**Status:** project structure only. The task files are empty and waiting for their owners.

## Setup (Python 3.12)

    python3.12 -m venv .venv
    source .venv/bin/activate        # Windows: .venv\Scripts\activate
    pip install -r requirements.txt

## Tasks

| # | Task | File | Owner |
|---|------|------|-------|
| 1 | OCR | `ocr.py` | |
| 2 | Redaction | `redact.py` | |
| 3 | Regex detection | `regex_detector.py` | |
| 4 | NER model | `ner.py` | |
| 5 | Text classifier | `classifier.py` | |
| 6 | Merging | `merge.py` | |
| 7 | Streamlit app + connecting parts | `app.py`, `pipeline.py` | |
| 8 | Test dataset | `data/` | |
| 9 | Evaluation | `evaluate.py` | |

## Functions to write

Use these names so the parts fit together. Types are in `schema.py`; images are BGR NumPy arrays (OpenCV).

| File | Function |
|------|----------|
| `ocr.py` | `extract_text(image) -> list[OCRItem]` |
| `regex_detector.py`, `ner.py`, `classifier.py` | `detect(items: list[OCRItem]) -> list[Detection]` |
| `merge.py` | `merge(items: list[OCRItem], detections: list[Detection]) -> list[Finding]` |
| `redact.py` | `highlight(image, findings: list[Finding]) -> image` and `redact(image, findings: list[Finding]) -> image` |
| `pipeline.py` | `analyze(image) -> list[Finding]` |

## Working together

- Work on a branch, then open a pull request.
- Ask the group before changing `schema.py`.
- Fake data only: never commit real secrets or personal info. GitHub may block realistic fake API keys.
- Run everything locally: never send screenshots or their text to an outside API.
