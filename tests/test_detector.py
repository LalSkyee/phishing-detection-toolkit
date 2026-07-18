import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from detector import url_analyzer, email_analyzer, features


class TestFeatures(unittest.TestCase):
    def test_levenshtein_identical(self):
        self.assertEqual(features.levenshtein("paypal", "paypal"), 0)

    def test_levenshtein_one_edit(self):
        self.assertEqual(features.levenshtein("paypal", "paypa1"), 1)

    def test_closest_brand_detects_lookalike(self):
        hit = features.closest_brand("paypa1.com")
        self.assertIsNotNone(hit)
        self.assertEqual(hit[0], "paypal")

    def test_closest_brand_ignores_exact_match(self):
        self.assertIsNone(features.closest_brand("paypal.com"))

    def test_is_ip_address(self):
        self.assertTrue(features.is_ip_address("192.168.1.5"))
        self.assertFalse(features.is_ip_address("example.com"))


class TestUrlAnalyzer(unittest.TestCase):
    def test_flags_ip_url(self):
        finding = url_analyzer.analyze_url("http://192.168.1.5/login")
        self.assertGreaterEqual(finding.score, 30)

    def test_flags_lookalike_domain(self):
        finding = url_analyzer.analyze_url("https://paypa1-secure-login.com/reset")
        self.assertGreaterEqual(finding.score, 60)
        self.assertEqual(finding.verdict, "likely phishing")

    def test_benign_url_scores_low(self):
        finding = url_analyzer.analyze_url("https://www.wikipedia.org/wiki/Phishing")
        self.assertLess(finding.score, 30)
        self.assertEqual(finding.verdict, "likely benign")


class TestEmailAnalyzer(unittest.TestCase):
    def test_phishing_sample(self):
        path = os.path.join(os.path.dirname(__file__), "..", "samples", "example_phish.eml")
        with open(path, "r", encoding="utf-8") as f:
            raw = f.read()
        finding = email_analyzer.analyze_email_text(raw)
        self.assertGreaterEqual(finding.score, 60)
        self.assertEqual(finding.verdict, "likely phishing")

    def test_legit_sample(self):
        path = os.path.join(os.path.dirname(__file__), "..", "samples", "example_legit.eml")
        with open(path, "r", encoding="utf-8") as f:
            raw = f.read()
        finding = email_analyzer.analyze_email_text(raw)
        self.assertLess(finding.score, 30)
        self.assertEqual(finding.verdict, "likely benign")


if __name__ == "__main__":
    unittest.main()
