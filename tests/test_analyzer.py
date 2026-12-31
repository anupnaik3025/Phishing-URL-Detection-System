import unittest
from feature_extractor import FEATURE_COLUMNS
from inbuilt_ai import build_inbuilt_bundle
from url_analyzer import analyze_url


class DummyBundle:
    @staticmethod
    def build(pred_prob_phish=0.05):
        class StubModel:
            def predict(self, X):
                return [1 if pred_prob_phish >= 0.5 else 0] * len(X)

            def predict_proba(self, X):
                return [[1.0 - pred_prob_phish, pred_prob_phish]] * len(X)

        return {
            "model": StubModel(),
            "feature_columns": FEATURE_COLUMNS,
            "openphish_urls": {"http://evil-active.example/login"},
            "threat_domains": {"evil-domain.xyz"},
            "trusted_domains": {"google.com", "github.com", "amazon.com", "ring.com"},
            "top_brand_labels": ("google.com", "amazon.com", "paypal.com", "microsoft.com"),
        }


class UrlAnalyzerTests(unittest.TestCase):
    def test_detects_malformed_links_and_syntax_errors(self):
        bundle = DummyBundle.build(0.05)
        bad_port = analyze_url("https://example.com:99999/test", bundle)
        self.assertFalse(bad_port["is_valid"])
        self.assertTrue(any("Port" in f["category"] for f in bad_port["findings"]))

        bad_ip = analyze_url("http://999.999.1.1/login", bundle)
        self.assertFalse(bad_ip["is_valid"])
        self.assertTrue(any("IP Number" in f["category"] for f in bad_ip["findings"]))

        xss = analyze_url("javascript:alert(1)", bundle)
        self.assertFalse(xss["is_valid"])
        self.assertEqual(xss["risk_level"], "critical")
        self.assertTrue(any("Hacker Link" in f["category"] for f in xss["findings"]))

    def test_detects_typosquatting_homograph_and_payloads(self):
        bundle = DummyBundle.build(0.10)
        typo = analyze_url("https://arnazon.com/login", bundle)
        self.assertTrue(typo["is_phishing"])
        self.assertTrue(any("Lookalike" in f["category"] or "Typosquatting" in f["category"] for f in typo["findings"]))

        homograph = analyze_url("https://аpple.com/signin", bundle)
        self.assertTrue(homograph["is_phishing"])
        self.assertTrue(any("Lookalike Letters" in f["category"] for f in homograph["findings"]))

        payload = analyze_url("https://example.org/files/update.exe", bundle)
        self.assertTrue(payload["is_phishing"])
        self.assertTrue(any("Malware" in f["category"] for f in payload["findings"]))

    def test_detects_threat_intel_matches_even_with_low_ml_prob(self):
        bundle = DummyBundle.build(0.02)
        hit = analyze_url("https://evil-domain.xyz/home", bundle)
        self.assertTrue(hit["is_phishing"])
        self.assertGreaterEqual(hit["risk_score"], 95)
        self.assertTrue(any("Blocklisted" in f["category"] for f in hit["findings"]))

    def test_allows_clean_trusted_urls(self):
        bundle = DummyBundle.build(0.02)
        clean = analyze_url("https://github.com/anupnaik3025/Phishing-URL-Detection-System", bundle)
        self.assertFalse(clean["is_phishing"])
        self.assertTrue(clean["is_valid"])
        self.assertEqual(clean["risk_level"], "safe")

    def test_inbuilt_ai_runs_without_external_joblib(self):
        bundle = build_inbuilt_bundle()
        self.assertEqual(bundle["source"], "inbuilt")
        safe_res = analyze_url("https://www.google.com/", bundle)
        phish_res = analyze_url("http://paypa1-secure-login.com/update", bundle)
        self.assertFalse(safe_res["is_phishing"])
        self.assertTrue(phish_res["is_phishing"])

    def test_live_check_skips_private_ip_for_ssrf_safety(self):
        bundle = DummyBundle.build(0.95)
        res = analyze_url("http://127.0.0.1/login", bundle, live_check=True)
        self.assertTrue(any("Local Address" in f["category"] for f in res["findings"]))


if __name__ == "__main__":
    unittest.main()
