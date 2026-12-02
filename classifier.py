"""Task 5: lightweight ML classifier for sensitive text.

Two parts, both fully local:

1. Line classifier: character n-gram TF-IDF + logistic regression that labels
   each OCR line sensitive / potentially_sensitive / safe. It is trained on a
   synthetic corpus generated from templates below (deliberately different
   wording and values from the evaluation screenshots in data/, so the eval
   measures generalisation, not memorisation). Training takes ~1 s and the
   model is cached in models/ (gitignored).
   It catches context the regexes miss, e.g. "the vault combo is 4471-alpha".

2. Entropy detector: flags long, random-looking tokens (Shannon entropy) as
   probable secrets even when they match no known key format.

Replace or fine-tune (e.g. a small transformer) later without changing detect().
"""
import math
import random
import re
import string
from collections import Counter
from functools import lru_cache
from pathlib import Path

from schema import Detection, OCRItem

MODEL_PATH = Path(__file__).resolve().parent / "models" / "line_classifier.joblib"
MIN_OCR_CONF = 0.4  # skip OCR junk from icons and photos
LINE_THRESHOLD = 0.85  # min probability before the classifier flags a line
PRICE = re.compile(r"\$\d[\d,]*\.\d\d\b|\d+%")
TOKEN = re.compile(r"[A-Za-z0-9+/_\-.]{16,}={0,2}")


# UUIDs and bare git/MD5/SHA hashes are identifiers. ponytail: a real hex key with no "key="
# or similar before it is skipped too; the regexes catch it when it is labelled.
NOT_SECRET = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}|[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}")


# ---------------------------------------------------------------- entropy
def shannon_entropy(s: str) -> float:
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def looks_random(tok: str) -> float:
    """0..1 score for how much a token looks like a generated secret."""
    t = tok.strip(".=-_")
    if NOT_SECRET.fullmatch(t):
        return 0.0
    if len(t) < 16 or "/" in t and t.count("/") > 3 or t.count(".") > 2:
        return 0.0  # paths, domains, dotted names
    classes = sum([any(c.islower() for c in t), any(c.isupper() for c in t), any(c.isdigit() for c in t)])
    if classes < 2 or not any(c.isdigit() for c in t):  # no digit: hyphenated words, not a key
        return 0.0
    h = shannon_entropy(t)
    if h < 3.5:
        return 0.0
    return min(1.0, 0.55 + 0.1 * (h - 3.5) + 0.01 * (len(t) - 16))


# ---------------------------------------------------------------- training data
def _rand(n, chars=string.ascii_letters + string.digits):
    return "".join(random.choice(chars) for _ in range(n))


FIRST = ["Alex", "Priya", "Omar", "Lena", "Chen", "Sofia", "Marcus", "Aisha", "Tom", "Nina", "Ravi", "Grace"]
LAST = ["Nguyen", "Okafor", "Schmidt", "Rossi", "Haddad", "Brooks", "Tanaka", "Singh", "Moreau", "Lopez"]
SENSITIVE_T = [
    "my password is {pw}", "the wifi password: {pw}", "login {user} / {pw}", "pin code {d4}",
    "secret={tok}", "token: {tok}", "api key {tok}", "client_secret = '{tok}'", "auth {tok}",
    "card number {cc}", "cvv {d3} exp 09/29", "routing {d9} account {d10}", "ssn {ssn}",
    "social security {ssn}", "passport no {pp}", "license number {pp}", "the vault combo is {d4}-{w}",
    "mother's maiden name {last}", "security answer: {w}", "recovery code {tok8}-{tok8}",
    "private key {tok}", "ssh-rsa {tok} {user}@laptop", "otp {d6}", "2fa backup {d6} {d6}",
    "{first} {last}, DOB {dob}", "patient {first} {last} diagnosed with {w}", "salary ${d5} per year",
    "home address {d3} {last} Ave", "bank login for {first}: {pw}", "export SECRET_KEY={tok}",
]
POTENTIAL_T = [
    "contact {first} {last}", "{first} {last} joined the channel", "sent by {first}", "cc {first} {last}",
    "server db-{d2}.internal", "host 172.16.{d2}.{d2}", "employee id E{d5}", "order #{d6} for {first}",
    "meeting with {first} at {d2}:30", "internal wiki /eng/{w}", "lives in {city}", "ticket assigned to {first} {last}",
    "username: {user}", "account {user}", "ext. {d4}", "cluster prod-{w}-{d2}",
]
SAFE_T = [
    "$ git pull origin main", "installing dependencies", "build succeeded in {d2}s", "{d2} tests passed",
    "def {w}(self, x):", "return {w}_list", "for i in range({d2}):", "import numpy as np", "print('{w}')",
    "Loading...", "Settings", "Save changes", "Cancel", "Open file", "View all", "Search",
    "the quick brown fox jumps over the lazy dog", "see you tomorrow", "lunch at noon?", "sounds good",
    "updated the readme", "fixed typo in docs", "page {d2} of {d2}", "version 2.{d2}.{d1}",
    "warning: deprecated function {w}", "GET /api/{w} 200", "Total: {d3} items", "click here to continue",
    "remember to push your branch", "ok thanks", "the meeting is in room B", "draft saved",
    "TIMEOUT = {d2}", "MAX_WORKERS = {d1}", "{w}.py — VS Code", "{w}.log", "{w}_{w}.json", "zsh — {w}",
    "bash — {w}", "Inbox — Mail", "{w}.py", "README.md", "Terminal", "# {w} settings", "Notes — {w}",
    "Model number: {W}-{d4}B", "Model {W}{d3}", "SKU {d6}", "Invoice {d4}-{d5}", "Order #{d6}", "Part no. {W}-{d3}",
    "Version {d2}.{d1}.{d1}", "ISBN: 978-{d1}-{d2}-{d6}-{d1}", "Tracking update {d2}", "Room {d3}",
    "client = {w}(token=API_TOKEN, retries={d1})", "return {w}(key={w}_key, limit={d2})", "def {w}(token, size={d2}):",
    "Welcome to Ubuntu {d2}.04 LTS", "Preferred language: English", "Last updated {d2} days ago",
    "{w} = {w}_{w}({w})", "except Exception as e:", "LOG_LEVEL=info", "DEBUG=false", "PORT={d4}", "color: #{hex}", "width: {d3}px", "# TODO refactor {w}",
]
WORDS = ["alpha", "orbit", "cedar", "falcon", "maple", "nimbus", "quartz", "harbor", "pixel", "summit", "parser", "widget"]
CITIES = ["Austin", "Denver", "Toronto", "Seattle", "Boston", "Phoenix"]


def _fill(t: str) -> str:
    d = lambda n: "".join(random.choice(string.digits) for _ in range(n))  # noqa: E731
    return t.format(
        pw=_rand(random.randint(8, 14), string.ascii_letters + string.digits + "!@#$%&"),
        tok=_rand(random.randint(20, 40)), tok8=_rand(8), user=random.choice(WORDS) + d(2),
        first=random.choice(FIRST), last=random.choice(LAST), w=random.choice(WORDS), city=random.choice(CITIES),
        cc=" ".join(d(4) for _ in range(4)), ssn=f"{d(3)}-{d(2)}-{d(4)}", pp=random.choice("ABCXYZ") + d(8),
        dob=f"{random.randint(1, 12)}/{random.randint(1, 28)}/19{d(2)}", hex=_rand(6, "0123456789abcdef"),
        W=_rand(2, string.ascii_uppercase), d1=d(1), d2=d(2), d3=d(3), d4=d(4), d5=d(5), d6=d(6), d9=d(9), d10=d(10),
    )


def training_corpus(n_per_template: int = 25, seed: int = 0):
    random.seed(seed)
    X, y = [], []
    for templates, label in ((SENSITIVE_T, "sensitive"), (POTENTIAL_T, "potentially_sensitive"), (SAFE_T, "safe")):
        for t in templates:
            for _ in range(n_per_template):
                X.append(_fill(t))
                y.append(label)
    return X, y


def train(save: bool = True):
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline

    X, y = training_corpus()
    model = make_pipeline(
        TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), lowercase=True, min_df=2, sublinear_tf=True),
        LogisticRegression(max_iter=2000, C=4.0, class_weight="balanced"),
    )
    model.fit(X, y)
    if save:
        import joblib
        MODEL_PATH.parent.mkdir(exist_ok=True)
        joblib.dump(model, MODEL_PATH)
    return model


@lru_cache(maxsize=1)
def _model():
    # retrain when the templates in this file changed since the model was saved
    if MODEL_PATH.exists() and MODEL_PATH.stat().st_mtime >= Path(__file__).stat().st_mtime:
        import joblib
        return joblib.load(MODEL_PATH)
    return train()


# ---------------------------------------------------------------- detect
def detect(items: list[OCRItem]) -> list[Detection]:
    out: list[Detection] = []
    texts = [it["text"] for it in items if it["text"].strip()]
    kept = [it for it in items if it["text"].strip()]
    if not kept:
        return out

    model = _model()
    probs = model.predict_proba(texts)
    classes = list(model.classes_)
    for it, p in zip(kept, probs):
        label = classes[int(p.argmax())]
        conf = float(p.max())
        # A line with no value in it ("Pickup", "Cart $0.00") is UI text, not a secret.
        has_value = len(it["text"].split()) > 1 and any(c.isdigit() for c in PRICE.sub("", it["text"]))
        if label != "safe" and conf >= LINE_THRESHOLD and has_value and it["confidence"] >= MIN_OCR_CONF:
            out.append(Detection(
                ocr_id=it["id"], start=0, end=len(it["text"]), category="sensitive_context",
                label=label, score=round(conf * it["confidence"], 4), source="classifier",
            ))
        for m in TOKEN.finditer(it["text"]):
            s = looks_random(m.group())
            if s > 0:
                out.append(Detection(
                    ocr_id=it["id"], start=m.start(), end=m.end(), category="high_entropy_secret",
                    label="sensitive", score=round(s * it["confidence"], 4), source="classifier",
                ))
    return out


if __name__ == "__main__":
    from sklearn.model_selection import GroupKFold, StratifiedKFold, cross_val_score
    X, y = training_corpus()
    m = train(save=True)
    random_cv = cross_val_score(m, X, y, cv=StratifiedKFold(5, shuffle=True, random_state=0)).mean()
    # Harder, more honest: hold out whole templates, so test lines use wording never seen in training.
    groups = [i // 25 for i in range(len(X))]
    template_cv = cross_val_score(m, X, y, cv=GroupKFold(5), groups=groups).mean()
    print(f"CV accuracy, random split: {random_cv:.3f} | unseen templates: {template_cv:.3f}")
