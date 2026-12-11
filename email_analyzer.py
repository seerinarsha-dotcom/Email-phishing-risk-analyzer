#!/usr/bin/env python3
"""Email Risk Analyzer - flags emails that look like phishing and explains why.

Usage:
    python3 email_analyzer.py sample_emails.csv
    python3 email_analyzer.py sample_emails.csv -o results.csv
"""
import argparse
import csv
import re
from difflib import SequenceMatcher
from urllib.parse import urlparse

BRANDS_FILE = "brands_and_shorteners.txt"

# --- Rule lists ---------------------------------------------------------------
URGENT_PHRASES = [
    "immediately", "urgent", "suspended", "within 24 hours", "today",
    "final notice", "act now", "expires", "will be locked", "will be closed",
    "verify now",
]
CREDENTIAL_PHRASES = [
    "password", "passwords", "otp", "one-time code", "pin", "bank details",
    "account number", "card details", "cvv", "social security",
]
DANGEROUS_EXTENSIONS = {"exe", "scr", "bat", "js", "vbs", "ps1", "docm", "xlsm", "zip", "iso"}

URL_PATTERN = re.compile(r'https?://[^\s<>"\')\]]+', re.IGNORECASE)
IP_HOST_PATTERN = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
# Lookalike tricks: digits that look like letters (paypa1 -> paypal)
LEET_MAP = str.maketrans({"1": "l", "0": "o", "3": "e", "5": "s", "7": "t"})

# --- Points -------------------------------------------------------------------
PTS_URGENT_EACH = 2
PTS_URGENT_MAX = 4
PTS_CREDENTIAL = 4
PTS_DANGEROUS_ATTACHMENT = 4
PTS_OTHER_ATTACHMENT = 1
PTS_SHORTENER = 3
PTS_IP_LINK = 4
PTS_LOOKALIKE = 5

HIGH_SCORE = 7     # High needs score >= 7 AND at least 2 reasons
MEDIUM_SCORE = 3   # Medium needs score >= 3; anything lower is Low


def load_brands(path=BRANDS_FILE):
    """Read official brand domains and shortener domains from the text file."""
    brands, shorteners, section = [], set(), None
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1].lower()
                continue
            if section == "brands":
                name, domain = [p.strip() for p in line.split(",", 1)]
                brands.append((name, domain.lower()))
            elif section == "shorteners":
                shorteners.add(line.lower())
    return brands, shorteners


def registrable(host):
    """'portal.contoso.example' -> 'contoso.example'"""
    return ".".join(host.lower().split(".")[-2:])


def normalise(text):
    """Undo common character swaps so 'acme-bank' and 'acmeb4nk' compare fairly."""
    text = text.lower().translate(LEET_MAP).replace("-", "")
    return text.replace("rn", "m")


def find_lookalike(host, brands):
    """Return the brand name a host is imitating, or None."""
    host = host.lower()
    if registrable(host) in {domain for _, domain in brands}:
        return None                       # it IS the official domain
    labels = host.split(".")
    for name, domain in brands:
        brand_core = domain.split(".")[0]
        if len(brand_core) < 5:           # too short to compare safely
            continue
        for label in labels:
            similarity = SequenceMatcher(None, normalise(label), brand_core).ratio()
            if similarity >= 0.8:         # close enough to be a lookalike
                return name
    return None


def extract_links(text):
    """Find every http(s) link and strip trailing punctuation."""
    return [m.rstrip(".,;:!?") for m in URL_PATTERN.findall(text)]


def has_word(phrase, text):
    return re.search(rf"\b{re.escape(phrase)}\b", text) is not None


def label_for(score, n_reasons):
    if score >= HIGH_SCORE and n_reasons >= 2:
        return "High"
    if score >= MEDIUM_SCORE:
        return "Medium"
    return "Low"


def analyse_email(email, brands, shorteners):
    subject = email.get("subject", "")
    body = email.get("body", "")
    attachments = [a.strip() for a in email.get("attachments", "").split(";") if a.strip()]
    text = f"{subject} {body}"
    lower = text.lower()
    score, reasons = 0, []

    # 1. Urgent wording
    hits = [p for p in URGENT_PHRASES if has_word(p, lower)]
    if hits:
        pts = min(PTS_URGENT_EACH * len(hits), PTS_URGENT_MAX)
        score += pts
        reasons.append(f"+{pts} urgent wording: {', '.join(hits)}")

    # 2. Asks for passwords, codes or bank/card details
    hits = [p for p in CREDENTIAL_PHRASES if has_word(p, lower)]
    if hits:
        score += PTS_CREDENTIAL
        reasons.append(f"+{PTS_CREDENTIAL} asks for sensitive data: {', '.join(hits)}")

    # 3. Attachments
    for name in attachments:
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        if ext in DANGEROUS_EXTENSIONS:
            score += PTS_DANGEROUS_ATTACHMENT
            reasons.append(f"+{PTS_DANGEROUS_ATTACHMENT} risky attachment: {name}")
        else:
            score += PTS_OTHER_ATTACHMENT
            reasons.append(f"+{PTS_OTHER_ATTACHMENT} attachment: {name}")

    # 4. Links: shorteners, raw IPs, brand lookalikes
    for url in extract_links(text):
        host = (urlparse(url).hostname or "").lower()
        if not host:
            continue
        if IP_HOST_PATTERN.match(host):
            score += PTS_IP_LINK
            reasons.append(f"+{PTS_IP_LINK} link to raw IP address: {host}")
        elif host in shorteners or registrable(host) in shorteners:
            score += PTS_SHORTENER
            reasons.append(f"+{PTS_SHORTENER} shortened link: {host}")
        else:
            brand = find_lookalike(host, brands)
            if brand:
                score += PTS_LOOKALIKE
                reasons.append(f"+{PTS_LOOKALIKE} domain imitates {brand}: {host}")

    return {
        "id": email["id"],
        "label": label_for(score, len(reasons)),
        "score": score,
        "reasons": " | ".join(reasons) if reasons else "No warning signs found",
    }


def main():
    parser = argparse.ArgumentParser(description="Flag phishing-like emails and explain why.")
    parser.add_argument("emails_csv", help="CSV with id, sender, subject, body, attachments")
    parser.add_argument("-o", "--output", help="write id,label,score,reasons to this CSV")
    parser.add_argument("--brands", default=BRANDS_FILE, help="brands/shorteners file")
    args = parser.parse_args()

    brands, shorteners = load_brands(args.brands)
    with open(args.emails_csv, newline="", encoding="utf-8") as f:
        emails = list(csv.DictReader(f))

    results = [analyse_email(e, brands, shorteners) for e in emails]
    for r in results:
        print(f"{r['id']:<6} {r['label']:<7} score={r['score']:<3} {r['reasons']}")

    if args.output:
        with open(args.output, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["id", "label", "score", "reasons"])
            writer.writeheader()
            writer.writerows(results)
        print(f"\nSaved {len(results)} results to {args.output}")


if __name__ == "__main__":
    main()
