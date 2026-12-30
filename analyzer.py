import csv, re, sys
from difflib import SequenceMatcher
from urllib.parse import urlparse

brands, shorteners = {}, set()
with open("brands_and_shorteners.txt") as f:
    for line in f:
        line = line.strip().lower()
        if not line or line.startswith("#"):
            continue
        if "|" in line:
            name, domain = line.split("|")
            brands[name] = domain
        else:
            shorteners.add(line)

def registered(host):
    return ".".join(host.split(".")[-2:])

def check_domain(host, found):
    reg = registered(host)
    if reg in brands.values() or reg in shorteners:
        return
    plain = host.replace("rn", "m")
    plain = plain.translate(str.maketrans("0135", "oles"))
    label = reg.split(".")[0]
    for name in brands:
        close = SequenceMatcher(None, label, name).ratio() > 0.8
        if name in plain or close:
            found[f"{host} imitates {name}"] = 4

def analyze(row):
    found = {}
    text = (row["subject"] + " " + row["body"]).lower()
    rules = [
        (r"immediately|suspended|blocked|today|within 24 hours|final notice",
         "urgency or threat", 2),
        (r"\b(password|otp|pin|cvv|card details|account number|ifsc|kyc)\b",
         "asks for secrets", 3),
        (r"prize|cashback|easy money|winner|you have won",
         "too good to be true", 2),
    ]
    for pattern, reason, points in rules:
        if re.search(pattern, text):
            found[reason] = points

    risky = (".zip", ".docm", ".xlsm", ".exe", ".js", ".html", ".iso")
    if row.get("attachment", "").strip().lower().endswith(risky):
        found["risky attachment"] = 3

    check_domain(row["sender"].split("@")[-1].strip().lower(), found)

    for link in re.findall(r"https?://[^\s<>\"']+", row["body"]):
        host = urlparse(link).hostname
        if not host:
            continue
        host = host.rstrip(".")
        if re.fullmatch(r"\d+(\.\d+){3}", host):
            found["link to raw IP address"] = 4
        elif registered(host) in shorteners:
            found["shortened link"] = 3
        else:
            check_domain(host, found)

    score = sum(found.values())
    label = "High" if score >= 4 else "Medium" if score >= 2 else "Low"
    return label, score, found

with open(sys.argv[1], newline="", encoding="utf-8") as f:
    rows = list(csv.DictReader(f))

with open(sys.argv[2], "w", newline="") as f:
    out = csv.writer(f)
    out.writerow(["id", "label"])
    for row in rows:
        label, score, found = analyze(row)
        out.writerow([row["id"], label])
        print(row["id"], label, score, "; ".join(found) or "no warning signs")
