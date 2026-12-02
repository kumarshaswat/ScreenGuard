"""Run: python test_detect.py   False-positive and recall checks on real UI text."""
import classifier
import merge
import ner
import ocr
import regex_detector


def found(module, *lines, conf=0.95):
    items = [{"id": i, "text": t, "box": [0, 40 * i, 10 * len(t), 40 * i + 20], "confidence": conf}
             for i, t in enumerate(lines)]
    return [lines[d["ocr_id"]][d["start"]:d["end"]] for d in module.detect(items)]


# store page text that used to be blacked out
page = ["Search everything at Walmart online and in store", "My Items", "Reorder", "Account", "Pickup",
        "Aroma Tray, 26dB Quiet Humidifier for Home,", "Baby Bedroom, White", "Custom Humidity Setting, Light Indicator &",
        "Precise Humidity Control.", "Any Austin - YouTube", "Account - $0.00"]
assert not found(ner, *page), found(ner, *page)
assert not found(classifier, *page), found(classifier, *page)
assert not found(classifier, "grid-template-Columns-layout")
assert not found(ner, "Name: Maria Gonzalez", conf=0.2)  # OCR junk
assert not found(ner, "Dear Customer,"), found(ner, "Dear Customer,")

# things that must still be caught
assert found(ner, "Hi, Alex K") == ["Alex K"]
assert found(ner, "Name: Daniel Kim") == ["Daniel Kim"]
assert found(ner, "Maria Gonzalez 10:42 AM", "hey can you send me the login?") == ["Maria Gonzalez"]
assert found(ner, "Ships to Springfield, 62701") == ["Springfield, 62701"]
assert found(ner, "Plano, TX 75074") and not found(ner, "Order 88120-B is being prepared")
assert found(ner, "3000 Northside Blvd") == ["3000 Northside Blvd"]
assert found(classifier, "key is zX81kQp02LmN7vRt93Bd")

def kinds(line):
    return [(k, line[s:e]) for s, e, k, _, _ in regex_detector.find_spans(line)]


# keys are named by what they are, also when two sit on one line
assert kinds("GITHUB_TOKEN=abc123def456")[0][0] == "github_token"
assert kinds("STRIPE_KEY=abc123def456")[0][0] == "api_key"
assert kinds("DB_PASSWORD=abc123def456")[0][0] == "password"
assert {k for k, _ in kinds("token: abc123def pass: zzz999yyy")} >= {"access_token", "password"}
for line, value in [("Bank account: 000123456789", "000123456789"), ("Routing: 110000000", "110000000"),
                    ("Driver license: D1234567", "D1234567"), ("pin: 8842", "8842"), ("the door code is 4471", "4471"),
                    ("IP 2001:db8::8a2e:370:7334", "2001:db8::8a2e:370:7334"), ("my social is 219 09 9999", "219 09 9999"),
                    ("pw hunter2", "hunter2"), ("use password Maple!Leaf88 for it", "Maple!Leaf88"), ("CVV: 737", "737")]:
    assert value in [v for _, v in kinds(line)], (line, kinds(line))
for line in ["build 1.2.3.4 is live", "password is required", "the token is expired", "Meeting at 14:32:07",
             "zip code: 62704", "Order #: 100482", "std::vector", "Password: ********"]:
    assert not kinds(line), (line, kinds(line))
assert not found(classifier, "UUID: 123e4567-e89b-12d3-a456-426614174000")

# a half-matched secret is hidden whole, and a trailing "!" stays part of a password
t = "From: <jordan.ramirez@example.com>"
assert t[slice(*merge._whole_token(t, 14, 25))] == "jordan.ramirez@example.com"
t = "login: bob / Summer2026!"
assert t[slice(*merge._whole_token(t, 13, 24))] == "Summer2026!"
t = "password:abc123."
assert t[slice(*merge._whole_token(t, 9, 12))] == "abc123"

# plain words and numbers are never joined
assert not any(ocr.TECH.search(w) for w in ("January", "2025", "Branches", "Hello"))
assert found(ner, "Alex Kumar 9:15 AM") == ["Alex Kumar"]
assert not found(ner, "Last Updated 3:30 PM")
print("ok")
