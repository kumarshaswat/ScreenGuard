"""Task 7: Streamlit demo — upload, review, redact, download.

    streamlit run app.py

Everything runs locally; the screenshot never leaves this machine.
"""
from pathlib import Path

import cv2
import numpy as np
import streamlit as st

import pipeline
import redact

ROOT = Path(__file__).resolve().parent
st.set_page_config(page_title="ScreenGuard", layout="wide")

st.title("ScreenGuard")
st.caption("Find and redact sensitive information in screenshots before you share them. "
           "Runs fully on this machine: no image or text is sent anywhere.")

# ---------------------------------------------------------------- sidebar
with st.sidebar:
    st.header("Settings")
    detectors = st.multiselect("Detectors", ["regex", "ner", "classifier"], default=["regex", "ner", "classifier"])
    show_potential = st.checkbox("Include 'potentially sensitive' (IPs, orgs, places)", value=True)
    min_score = st.slider("Minimum confidence", 0.0, 1.0, 0.3, 0.05)
    method = st.radio("Redaction style", ["black", "blur", "pixelate"], index=0,
                      format_func=lambda m: {"black": "Solid black (secure)", "blur": "Blur (cosmetic)",
                                             "pixelate": "Pixelate (cosmetic)"}[m])
    if method != "black":
        st.warning("Blurred or pixelated text can sometimes be recovered. Use solid black for real secrets.")

samples = sorted((ROOT / "data").glob("*.png"))
c1, c2 = st.columns([2, 1])
with c1:
    upload = st.file_uploader("Upload a screenshot", type=["png", "jpg", "jpeg", "webp", "bmp"])
with c2:
    sample = st.selectbox("…or try a sample", ["—"] + [p.name for p in samples])

if upload is not None:
    data, key = upload.getvalue(), f"up:{upload.name}:{upload.size}"
elif sample != "—":
    data, key = (ROOT / "data" / sample).read_bytes(), f"sample:{sample}"
else:
    st.info("Upload a screenshot or pick a sample to start.")
    st.stop()

image = cv2.imdecode(np.frombuffer(data, np.uint8), cv2.IMREAD_COLOR)
if image is None:
    st.error("Could not read that image.")
    st.stop()


@st.cache_data(show_spinner="Reading text and looking for sensitive info…")
def run(key: str, _image: np.ndarray, dets: tuple):
    return pipeline.analyze_detailed(_image, detectors=dets)


result = run(key, image, tuple(detectors))
findings = [f for f in result["findings"]
            if f["score"] >= min_score and (show_potential or f["label"] == "sensitive")]

# Manual boxes the user adds for anything we missed.
st.session_state.setdefault("manual", {})
manual = st.session_state["manual"].setdefault(key, [])

# ---------------------------------------------------------------- review
st.subheader(f"{len(findings)} item(s) flagged")
left, right = st.columns(2)

with right:
    st.markdown("**Choose what to redact**")
    selected = []
    for f in findings:
        badge = "🔴" if f["label"] == "sensitive" else "🟠"
        text = f["text"] if len(f["text"]) <= 40 else f["text"][:37] + "…"
        checked = st.checkbox(
            f"{badge} #{f['id']} **{f['category']}** — `{text}`  ({f['score']:.2f}, {'+'.join(f['sources'])})",
            value=True, key=f"{key}:{f['id']}:{detectors}")
        if checked:
            selected.append(f)

    with st.expander("Add a box manually (something was missed)"):
        h, w = image.shape[:2]
        mc = st.columns(4)
        x1 = mc[0].number_input("x1", 0, w, 0)
        y1 = mc[1].number_input("y1", 0, h, 0)
        x2 = mc[2].number_input("x2", 0, w, min(w, 100))
        y2 = mc[3].number_input("y2", 0, h, min(h, 30))
        if st.button("Add box") and x2 > x1 and y2 > y1:
            manual.append([int(x1), int(y1), int(x2), int(y2)])
        if manual:
            st.write(f"{len(manual)} manual box(es)")
            if st.button("Clear manual boxes"):
                manual.clear()

boxes = selected + [{"id": f"m{i}", "text": "", "box": b, "category": "manual", "label": "sensitive",
                     "score": 1.0, "sources": []} for i, b in enumerate(manual)]

with left:
    tab1, tab2, tab3 = st.tabs(["Detections", "Redacted preview", "Original"])
    rgb = lambda im: cv2.cvtColor(im, cv2.COLOR_BGR2RGB)  # noqa: E731
    tab1.image(rgb(redact.highlight(image, findings)), width="stretch")
    redacted = redact.redact(image, boxes, method=method)
    tab2.image(rgb(redacted), width="stretch")
    tab3.image(rgb(image), width="stretch")

ok, png = cv2.imencode(".png", redacted)
name = (upload.name if upload else sample).rsplit(".", 1)[0]
st.download_button("Download redacted PNG", png.tobytes(), file_name=f"{name}_redacted.png",
                   mime="image/png", type="primary")

with st.expander("Details: OCR text and timing"):
    t = result["timings"]
    st.write(" · ".join(f"{k}: {v * 1000:.0f} ms" for k, v in t.items()))
    st.dataframe([{"id": it["id"], "text": it["text"], "confidence": round(it["confidence"], 2)}
                  for it in result["items"]], width="stretch")
