import unittest
from feature_extractor import extract_url_features, FEATURE_COLUMNS

class FeatureExtractorTests(unittest.TestCase):
    def test_returns_stable_feature_set(self):
        features = extract_url_features("https://example.com")
        self.assertEqual(list(features.keys()), FEATURE_COLUMNS)
        self.assertGreater(features["url_length"], 0)

    def test_https_is_detected(self):
        self.assertEqual(extract_url_features("https://example.com")["has_https"], 1.0)
        self.assertEqual(extract_url_features("http://example.com")["has_https"], 0.0)

    def test_ip_host_is_detected(self):
        self.assertEqual(extract_url_features("http://192.168.1.1/login")["has_ip_host"], 1.0)

    def test_suspicious_terms_are_counted(self):
        self.assertGreater(extract_url_features("http://example.com/verify-account")["suspicious_keyword_count"], 0)

if __name__ == "__main__":
    unittest.main()
