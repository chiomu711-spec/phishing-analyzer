# Phishing Email Analyzer

A simple Python tool that parses `.eml` files and performs automated phishing analysis — header inspection, URL extraction, and risk scoring.

## What It Does

* Extracts key headers: From, Subject, Authentication-Results
* Parses SPF, DKIM, and DMARC results
* Extracts all URLs from the email body (handles both defanged `hxxps://` and normal `https://` formats)
* Assigns a risk score based on suspicious indicators
* Outputs a verdict: LOW RISK, SUSPICIOUS, or LIKELY PHISHING

## Scoring Rationale

The risk score is a sum of weighted indicators. Thresholds are set so that:

- **25–54** → SUSPICIOUS
- **55+** → LIKELY PHISHING

| Indicator | Weight | Why |
|---|---|---|
| DMARC permerror / fail | +30 | DMARC is the strongest sender-authentication signal; failure means the domain owner's policy could not be evaluated or was violated |
| Sender domain is Firebase hosting | +20 | Legitimate banks do not send from Firebase |
| Return-Path domain ≠ From domain | +20 | Common in bulk mail, but also in spoofing; treated as a weak signal |
| Click-through URL goes to Thinkific | +15 | Attackers route through legitimate platforms to evade URL blocklists |
| No DMARC result reported | +15 | Missing authentication data is itself a weak signal |

These weights are heuristic, not calibrated. They are documented so a reviewer can see the reasoning and adjust them.

## How to Run

    python3 phishing_analyzer.py phishing.eml

## Running Tests

    python3 -m unittest discover -v

Tests cover URL extraction (including defanged URLs), domain parsing, and scoring logic — 19 tests total.

## Sample Analysis

**Sample:** `phishing.eml`

**Headers:**

* From: "DBS/POSB." noreply@substackss.firebaseapp.com
* Subject: Account Notice: Digital Token Update Needed
* SPF: pass
* DKIM: pass
* DMARC: permerror

**URLs found:**

* hxxps://www[.]dbs[.]com[.]sg/.../brand-left[.]png — real DBS logo image
* hxxps://email[.]notify[.]thinkific[.]com/... — click-through URL to Thinkific
* hxxps://bing[.]com — unsubscribe link

**Output:**

    Risk Score: 65
    Verdict: LIKELY PHISHING
    Reasons:
      - DMARC permerror - could not be evaluated (+30)
      - Sender is Firebase hosting, not a bank domain (+20)
      - Click-through URL goes to Thinkific (+15)

### Second Sample: Legitimate Bulk Email

**Sample:** `sample2.eml`

A legitimate newsletter sent through SendGrid. The Return-Path check correctly flagged a subdomain mismatch (+20), but DMARC passed and the verdict remained LOW RISK. This demonstrates the tool distinguishes between real phishing and legitimate bulk email.

### Return-Path Check: Limitation on First Sample

The `phishing.eml` sample does not contain a `Return-Path` header, so the Return-Path check could not be evaluated on that file. This is because the sample was sourced from the `message-corpus` repository, which strips routing headers (`Received`, `Return-Path`, etc.) to protect contributor privacy.

This limitation is documented here for transparency: the check is functional (as demonstrated on `sample2.eml`), but it requires a complete email with routing headers intact.

## Findings

1. **Display name spoofing** — claims to be DBS/POSB but actual sender is a Firebase domain
2. **SPF/DKIM pass is misleading** — they authenticated Firebase, not DBS bank
3. **DMARC permerror** — DMARC could not be evaluated at all
4. **Click-through URL** goes to Thinkific, a legitimate platform unrelated to the bank
5. **No malicious verdict on URL** — because attackers use legitimate domains to evade detection

## Verdict

**LIKELY PHISHING.** Display name spoofing + DMARC failure + unrelated click-through domain. SPF and DKIM passed for the sending infrastructure, not for the claimed sender domain.

## Sample Data

| File | Source | Notes |
|---|---|---|
| `phishing.eml` | message-corpus repository | Real phishing sample; routing headers (`Received`, `Return-Path`) stripped by the corpus maintainers for contributor privacy. This is why the Return-Path check could not run on this file. |
| `sample2.eml` | Legitimate bulk newsletter (SendGrid) | Negative control. DMARC passes; Return-Path is a SendGrid subdomain, flagged as a weak signal but not escalated. |

## Requirements

* Python 3.x
* No external dependencies (uses `email` and `re` from the standard library)

## Safety Note

Never click links from suspicious emails directly. Use urlscan.io or similar sandboxed tools to inspect URLs safely. This tool extracts URLs as text only — it does not visit them.
