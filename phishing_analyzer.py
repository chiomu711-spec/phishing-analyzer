import email
from email.policy import default
import re
import sys

def get_domain(address):
    match = re.search(r'@([\w.-]+)', address)
    return match.group(1).lower() if match else ''

def load_email(path):
    with open(path, 'rb') as f:
        return email.message_from_binary_file(f, policy=default)

def get_header(msg, name):
    value = msg.get(name, 'Not found')
    return value

def extract_urls(msg):
    all_text = ""
    for part in msg.walk():
        if part.get_content_type() in ['text/plain', 'text/html']:
            try:
                all_text += part.get_content() + "\n"
            except:
                pass
    urls = re.findall(r'hxxps?://[^\s<>"\']+|https?://[^\s<>"\']+', all_text)
    return sorted(set(urls))

def score(msg, auth, from_addr, urls):
    points = 0
    reasons = []
    auth_lower = auth.lower()

    if 'dmarc=permerror' in auth_lower:
        points += 30
        reasons.append("DMARC permerror - could not be evaluated (+30)")
    elif 'dmarc=fail' in auth_lower:
        points += 30
        reasons.append("DMARC failed (+30)")
    elif 'dmarc=' not in auth_lower:
        points += 15
        reasons.append("No DMARC result reported (+15)")

    if 'firebaseapp.com' in from_addr.lower():
        points += 20
        reasons.append("Sender is Firebase hosting, not a bank domain (+20)")

    for url in urls:
        u = url.lower()
        if 'thinkific' in u:
            points += 15
            reasons.append("Click-through URL goes to Thinkific (+15)")
    return_path = get_header(msg, 'Return-Path')
    from_domain = get_domain(from_addr)
    return_domain = get_domain(return_path)
    if from_domain and return_domain and from_domain != return_domain:
        points += 20
        reasons.append(f"Return-Path domain differs from From domain (+20)")

    if points >= 55:
        verdict = "LIKELY PHISHING"
    elif points >= 25:
        verdict = "SUSPICIOUS"
    else:
        verdict = "LOW RISK"

    return points, verdict, reasons

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 phishing_analyzer.py <file.eml>")
        sys.exit(1)

    path = sys.argv[1]
    msg = load_email(path)

    print("=" * 55)
    print(f"File: {path}")
    print(f"From: {get_header(msg, 'From')}")
    print(f"Subject: {get_header(msg, 'Subject')}")
    print(f"Authentication-Results: {get_header(msg, 'Authentication-Results')}")
    print("-" * 55)

    urls = extract_urls(msg)
    print(f"URLs found: {len(urls)}")
    for u in urls:
        print(f"  - {u}")

        points, verdict, reasons = score(
        msg,
        get_header(msg, 'Authentication-Results'),
        get_header(msg, 'From'),
        urls
    )
    print(f"Risk Score: {points}")
    print(f"Verdict: {verdict}")
    print("Reasons:")
    for r in reasons:
        print(f"  - {r}")
    print("=" * 55)
