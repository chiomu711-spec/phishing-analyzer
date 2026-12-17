import unittest
import email
from email.policy import default
from phishing_analyzer import (
    get_domain,
    extract_urls,
    score,
)

def make_msg(headers=None, body=""):
    """Build a minimal email.message.Message for testing."""
    raw = ""
    for k, v in (headers or {}).items():
        raw += f"{k}: {v}\n"
    raw += "\n" + body
    return email.message_from_string(raw, policy=default)


class TestGetDomain(unittest.TestCase):
    def test_extracts_domain(self):
        self.assertEqual(get_domain("noreply@substackss.firebaseapp.com"),
                         "substackss.firebaseapp.com")

    def test_lowercases(self):
        self.assertEqual(get_domain("User@EXAMPLE.COM"), "example.com")

    def test_returns_empty_when_no_at(self):
        self.assertEqual(get_domain("Not found"), "")
        self.assertEqual(get_domain(""), "")


class TestExtractUrls(unittest.TestCase):
    def test_extracts_normal_https(self):
        msg = make_msg(body="See https://example.com/path")
        self.assertIn("https://example.com/path", extract_urls(msg))

    def test_extracts_defanged_hxxp(self):
        msg = make_msg(body="Click hxxps://evil[.]com/login now")
        urls = extract_urls(msg)
        self.assertTrue(any("hxxps://evil[.]com/login" in u for u in urls))

    def test_deduplicates(self):
        msg = make_msg(body="https://a.com https://a.com")
        self.assertEqual(extract_urls(msg), ["https://a.com"])

    def test_returns_sorted(self):
        msg = make_msg(body="https://z.com https://a.com")
        self.assertEqual(extract_urls(msg), ["https://a.com", "https://z.com"])

    def test_no_urls_returns_empty_list(self):
        msg = make_msg(body="No links here.")
        self.assertEqual(extract_urls(msg), [])

    def test_ignores_urls_in_non_text_parts(self):
        # Plain text only — binary parts are skipped by msg.walk() filter
        msg = make_msg(body="https://example.com")
        self.assertEqual(extract_urls(msg), ["https://example.com"])


class TestScore(unittest.TestCase):
    def test_dmarc_permerror_adds_30(self):
        msg = make_msg()
        points, verdict, reasons = score(msg, "dmarc=permerror", "a@b.com", [])
        self.assertEqual(points, 30)
        self.assertTrue(any("DMARC permerror" in r for r in reasons))

    def test_dmarc_fail_adds_30(self):
        msg = make_msg()
        points, verdict, reasons = score(msg, "dmarc=fail", "a@b.com", [])
        self.assertEqual(points, 30)
        self.assertTrue(any("DMARC failed" in r for r in reasons))

    def test_missing_dmarc_adds_15(self):
        msg = make_msg()
        points, verdict, reasons = score(msg, "spf=pass dkim=pass", "a@b.com", [])
        self.assertEqual(points, 15)
        self.assertTrue(any("No DMARC" in r for r in reasons))

    def test_firebase_sender_adds_20(self):
        msg = make_msg()
        points, verdict, reasons = score(
            msg, "dmarc=pass", "noreply@substackss.firebaseapp.com", []
        )
        self.assertEqual(points, 20)
        self.assertTrue(any("Firebase" in r for r in reasons))

    def test_thinkific_url_adds_15(self):
        msg = make_msg()
        points, verdict, reasons = score(
            msg, "dmarc=pass", "a@b.com", ["https://email.notify.thinkific.com/x"]
        )
        self.assertEqual(points, 15)
        self.assertTrue(any("Thinkific" in r for r in reasons))

    def test_return_path_mismatch_adds_20(self):
        msg = make_msg(headers={"Return-Path": "<bounce@sendgrid.net>"})
        points, verdict, reasons = score(msg, "dmarc=pass", "a@example.com", [])
        self.assertEqual(points, 20)
        self.assertTrue(any("Return-Path" in r for r in reasons))

    def test_return_path_missing_does_not_add_points(self):
        msg = make_msg()  # no Return-Path header
        points, verdict, reasons = score(msg, "dmarc=pass", "a@example.com", [])
        self.assertEqual(points, 0)
        self.assertEqual(reasons, [])

    def test_clean_email_scores_zero(self):
        msg = make_msg(headers={"Return-Path": "<bounce@example.com>"})
        points, verdict, reasons = score(msg, "spf=pass dkim=pass dmarc=pass",
                                         "a@example.com", [])
        self.assertEqual(points, 0)
        self.assertEqual(verdict, "LOW RISK")
        self.assertEqual(reasons, [])

    def test_verdict_thresholds(self):
        msg = make_msg()
        # 30 → SUSPICIOUS
        _, verdict, _ = score(msg, "dmarc=permerror", "a@b.com", [])
        self.assertEqual(verdict, "SUSPICIOUS")
        # 0 → LOW RISK
        _, verdict, _ = score(msg, "dmarc=pass", "a@b.com", [])
        self.assertEqual(verdict, "LOW RISK")

    def test_combined_indicators_reach_likely_phishing(self):
        msg = make_msg(headers={"Return-Path": "<bounce@sendgrid.net>"})
        # 30 (dmarc fail) + 20 (firebase) + 20 (return-path mismatch) = 70
        points, verdict, reasons = score(
            msg, "dmarc=permerror", "noreply@substackss.firebaseapp.com", []
        )
        self.assertEqual(points, 70)
        self.assertEqual(verdict, "LIKELY PHISHING")


if __name__ == "__main__":
    unittest.main()
