"""Task 8: generate synthetic screenshots with known (fake) sensitive data.

Each screenshot is described as lines of segments. A segment is plain text or
(text, category, label). We render with PIL and record the exact pixel box of
every labelled segment, which gives pixel-accurate ground truth for evaluate.py.

    python data/make_synthetic.py          # writes data/sahas_XX.png + .json (dev set)
    python data/make_synthetic.py --heldout  # writes data/heldout/ (different fonts,
                                             # sizes and content; never used for tuning)

ALL DATA IS FAKE. Keys are random or documented example values
(e.g. AWS's AKIAIOSFODNN7EXAMPLE), names and numbers are invented, and
phone numbers use the reserved 555-01xx range.
"""
import json
import random
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

OUT = Path(__file__).resolve().parent
PREFIX = "sahas"
random.seed(7)

MONO = ["/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", "DejaVuSansMono.ttf", "Menlo.ttc", "consola.ttf"]
SANS = ["/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "DejaVuSans.ttf", "Arial.ttf", "Helvetica.ttc"]


def font(candidates, size):
    for c in candidates:
        try:
            return ImageFont.truetype(c, size)
        except OSError:
            continue
    return ImageFont.load_default(size)


def rand_token(n, alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"):
    return "".join(random.choice(alphabet) for _ in range(n))


S, P = "sensitive", "potentially_sensitive"
THEMES = {
    "dark": dict(bg=(30, 30, 30), fg=(220, 220, 220), bar=(50, 50, 50), accent=(120, 200, 120)),
    "light": dict(bg=(255, 255, 255), fg=(30, 30, 30), bar=(235, 235, 240), accent=(60, 100, 200)),
    "editor": dict(bg=(40, 44, 52), fg=(200, 205, 215), bar=(33, 37, 43), accent=(198, 120, 221)),
}

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyNDIifQ." + rand_token(22)
GH = "ghp_" + rand_token(36)
STRIPE = "sk_live_" + rand_token(24)
GOOGLE = "AIza" + rand_token(35, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
SLACK = "xoxb-" + "-".join(rand_token(12, "0123456789") for _ in range(2)) + "-" + rand_token(24)

SCREENS = [
    ("terminal", "dark", "mono", "zsh — deploy", [
        ["$ export AWS_ACCESS_KEY_ID=", (AWS_KEY, "aws_access_key", S)],
        ["$ export AWS_SECRET_ACCESS_KEY=", (AWS_SECRET, "aws_secret_key", S)],
        ["$ aws s3 ls s3://team-builds"],
        ["2026-11-30 14:02:11  build-1182.zip"],
        ["$ ssh deploy@", ("10.0.4.17", "ip_address", P)],
        ["deploy@", ("10.0.4.17", "ip_address", P), "'s password: ********"],
        ["Welcome to Ubuntu 24.04 LTS"],
    ]),
    ("env_file", "editor", "mono", ".env — ScreenGuard", [
        ["# local development settings"],
        ["DEBUG=true"],
        ["PORT=8080"],
        ["DB_PASSWORD=", ("Sup3rS3cret!2026", "password", S)],
        ["STRIPE_SECRET_KEY=", (STRIPE, "api_key", S)],
        ["DATABASE_URL=", ("postgres://admin:hunter2@db.internal:5432/app", "connection_string", S)],
        ["LOG_LEVEL=info"],
    ]),
    ("chat", "light", "sans", "#backend-team", [
        [("Maria Gonzalez", "name", S), "  10:42 AM"],
        ["hey can you send me the staging login? mine expired"],
        [("Kevin Patel", "name", S), "  10:44 AM"],
        ["sure, username is admin and password is ", ("Tr0ub4dor&3", "password", S)],
        ["also call me at ", ("(469) 555-0182", "phone", S), " if it doesn't work"],
        [("Maria Gonzalez", "name", S), "  10:45 AM"],
        ["thanks, standup moved to 11 btw"],
    ]),
    ("email", "light", "sans", "Inbox — Mail", [
        ["From: ", ("Jennifer Walsh", "name", S), " <", ("jennifer.walsh@acmecorp.com", "email", S), ">"],
        ["To: ", ("billing@northwind-supply.com", "email", S)],
        ["Subject: Updated payment details"],
        [""],
        ["Hi team, please charge the order to card ", ("4111 1111 1111 1111", "credit_card", S)],
        ["and ship it to ", ("1200 Elm Street", "address", S), ", Suite 400."],
        ["Thanks, ", ("Jennifer Walsh", "name", S)],
    ]),
    ("form", "light", "sans", "Patient Intake Form", [
        ["Full Name:  ", ("Daniel Kim", "name", S)],
        ["Date of Birth:  ", ("04/17/1991", "date_of_birth", S)],
        ["SSN:  ", ("123-45-6789", "ssn", S)],
        ["Email:  ", ("dkim.home@examplemail.com", "email", S)],
        ["Phone:  ", ("214-555-0147", "phone", S)],
        ["Address:  ", ("88 Willow Creek Drive", "address", S)],
        ["Preferred contact time: mornings"],
    ]),
    ("code", "editor", "mono", "config.py — VS Code", [
        ["import os"],
        [""],
        ["GOOGLE_MAPS_KEY = \"", (GOOGLE, "api_key", S), "\""],
        ["GITHUB_TOKEN = \"", (GH, "github_token", S), "\""],
        ["TIMEOUT_SECONDS = 30"],
        ["def get_client():"],
        ["    return Client(token=GITHUB_TOKEN, retries=3)"],
    ]),
    ("logs", "dark", "mono", "app.log", [
        ["INFO  request from ", ("192.168.1.24", "ip_address", P), " GET /api/health 200"],
        ["INFO  user=", ("sam.rivera@company.io", "email", S), " logged in"],
        ["DEBUG Authorization: Bearer ", (JWT, "jwt", S)],
        ["WARN  slow query took 812ms"],
        ["INFO  slack webhook token ", (SLACK, "slack_token", S)],
        ["INFO  worker 3 finished batch 77"],
    ]),
    # Negative examples: no sensitive content. Used for false-positive rate.
    ("terminal_safe", "dark", "mono", "zsh — ScreenGuard", [
        ["$ git status"],
        ["On branch main"],
        ["Your branch is up to date with 'origin/main'."],
        ["nothing to commit, working tree clean"],
        ["$ python -m pytest -q"],
        ["12 passed in 1.84s"],
        ["$ ls data/"],
    ]),
    ("doc_safe", "light", "sans", "Notes — Meeting", [
        ["Sprint planning notes"],
        ["- finish the OCR module and add unit tests"],
        ["- the redaction step should default to solid boxes"],
        ["- evaluate on at least ten screenshots before Friday"],
        ["- record the demo under ten minutes"],
        ["Action items are tracked on the project board."],
    ]),
    ("code_safe", "editor", "mono", "utils.py — VS Code", [
        ["def chunk(items, size):"],
        ["    \"\"\"Split a list into fixed-size pieces.\"\"\""],
        ["    for i in range(0, len(items), size):"],
        ["        yield items[i:i + size]"],
        [""],
        ["MAX_RETRIES = 5"],
        ["print(list(chunk(range(10), 3)))"],
    ]),
]


LIB_MONO = ["/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf"] + MONO
LIB_SANS = ["/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"] + SANS
SERIF = ["/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf", "Georgia.ttf"] + SANS

HELDOUT = [
    ("terminal", "light", "libmono", 17, "Terminal — psql", [
        ["$ psql \"host=", ("172.20.8.3", "ip_address", P), " user=analytics password=", ("Gr4ph!te_77", "password", S), "\""],
        ["psql (16.2)"],
        ["analytics=> SELECT count(*) FROM orders;"],
        ["  count  "],
        [" 184220"],
        ["analytics=> \\q"],
    ]),
    ("chat", "dark", "libsans", 22, "Messages", [
        [("Olivia Bennett", "name", S)],
        ["my new number is ", ("+1 972-555-0119", "phone", S)],
        ["and the garage code is ", ("4471", "access_code", S), ", don't share it"],
        [("Rahul Mehta", "name", S)],
        ["got it. sending the invoice to ", ("rahul.mehta@fastmail.example", "email", S)],
        ["see you at the review tomorrow"],
    ]),
    ("settings", "light", "libsans", 18, "Developer Settings — Browser", [
        ["Personal access tokens"],
        ["Token name: ci-runner"],
        ["Value: ", ("ghp_" + rand_token(36), "github_token", S)],
        ["Created by ", ("Laura Chen", "name", S), " on Nov 3"],
        ["Webhook URL: https://hooks.example.com/build"],
        ["Signing secret: ", ("whsec_" + rand_token(28), "api_key", S)],
    ]),
    ("receipt", "light", "serif", 19, "Order Confirmation", [
        ["Thank you for your order, ", ("Marcus Webb", "name", S), "!"],
        ["Billing: Visa ending in 4242"],
        ["Card: ", ("5555 5555 5555 4444", "credit_card", S)],
        ["Ship to: ", ("4518 Maple Avenue", "address", S), ", Plano TX"],
        ["Order total: $84.17"],
        ["Questions? Reply to this email."],
    ]),
    ("yaml", "editor", "libmono", 18, "docker-compose.yml", [
        ["services:"],
        ["  db:"],
        ["    image: postgres:16"],
        ["    environment:"],
        ["      POSTGRES_PASSWORD: ", ("p0stgr3s-Local-99", "password", S)],
        ["      OPENAI_API_KEY: ", ("sk-proj-" + rand_token(40), "api_key", S)],
        ["    ports: [\"5432:5432\"]"],
    ]),
    ("doc_safe", "light", "serif", 21, "Lecture Notes", [
        ["Week 12: adversarial machine learning"],
        ["Evasion attacks perturb inputs at test time."],
        ["Poisoning attacks corrupt the training data."],
        ["Defenses include adversarial training and input filtering."],
        ["Read chapter 9 before the next class."],
    ]),
]
FAMILIES = {"mono": MONO, "sans": SANS, "libmono": LIB_MONO, "libsans": LIB_SANS, "serif": SERIF}


KEYLIKE = {"aws_access_key", "aws_secret_key", "api_key", "github_token", "slack_token", "jwt"}


def render(idx, kind, theme_name, family, title, lines, fsize=20, out=OUT, prefix=PREFIX, idx_fmt="{:02d}"):
    t = THEMES[theme_name]
    f = font(FAMILIES[family], fsize)
    tf = font(SANS, 15)
    line_h, margin, top = int(fsize * 1.7), 28, 54
    W = 1280
    H = top + margin + line_h * len(lines) + margin
    img = Image.new("RGB", (W, H), t["bg"])
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 36], fill=t["bar"])
    for k, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([14 + k * 22, 12, 26 + k * 22, 24], fill=c)
    d.text((W // 2, 18), title, font=tf, fill=t["fg"], anchor="mm")

    regions = []
    for r, segs in enumerate(lines):
        x, y = margin, top + margin + r * line_h
        for seg in segs:
            if isinstance(seg, tuple):
                text, cat, label = seg
                color = t["fg"]
            else:
                text, cat, label, color = seg, None, None, t["fg"]
            d.text((x, y), text, font=f, fill=color)
            w = f.getlength(text)
            if cat:
                bx = d.textbbox((x, y), text, font=f)
                # Store only a prefix of key-like values so GitHub push protection doesn't
                # block the repo over fake keys. Evaluation only uses the boxes.
                shown = text[:8] + "..." if cat in KEYLIKE else text
                regions.append({"text": shown, "box": [int(bx[0]), int(bx[1]), int(bx[2]), int(bx[3])],
                                "category": cat, "label": label})
            x += w
    name = f"{prefix}_{idx_fmt.format(idx)}"
    img.save(out / f"{name}.png")
    (out / f"{name}.json").write_text(json.dumps(
        {"image": f"{name}.png", "type": kind, "regions": regions}, indent=2))
    return name, len(regions)


if __name__ == "__main__":
    import sys
    if "--heldout" in sys.argv:
        random.seed(2026)
        out = OUT / "heldout"
        out.mkdir(exist_ok=True)
        for i, (kind, theme, fam, size, title, lines) in enumerate(HELDOUT, 1):
            name, n = render(i, kind, theme, fam, title, lines, fsize=size, out=out, idx_fmt="h{:02d}")
            print(f"{name}: {kind:<14} {n} sensitive regions")
    else:
        for i, spec in enumerate(SCREENS, 1):
            name, n = render(i, *spec)
            print(f"{name}: {spec[0]:<14} {n} sensitive regions")
