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

    def test_bare_domain_canonicalization_matches_www_and_trailing_slash(self):
        self.assertEqual(
            extract_url_features("example.com"),
            extract_url_features("https://www.example.com/"),
        )

    def test_ip_host_is_detected(self):
        self.assertEqual(extract_url_features("http://192.168.1.1/login")["has_ip_host"], 1.0)

    def test_suspicious_terms_are_counted(self):
        self.assertGreater(extract_url_features("http://example.com/verify-account")["suspicious_keyword_count"], 0)

    def test_brand_impersonation_and_at_authority_handling(self):
        self.assertEqual(
            extract_url_features("https://login.microsoft.com.verify-user.com/auth")["has_brand_impersonation"],
            1.0,
        )
        self.assertEqual(
            extract_url_features("https://docs.microsoft.com/en-us/azure")["has_brand_impersonation"],
            0.0,
        )
        self.assertEqual(extract_url_features("https://medium.com/@author/post")["has_at_symbol"], 0.0)
        self.assertEqual(extract_url_features("https://google.com@evil.com/login")["has_at_symbol"], 1.0)

    def test_trusted_tld_and_consonant_run_features(self):
        self.assertEqual(extract_url_features("https://library.vanderbilt.edu")["has_trusted_tld"], 1.0)
        self.assertEqual(extract_url_features("https://www.cancer.gov")["has_trusted_tld"], 1.0)
        self.assertGreaterEqual(
            extract_url_features("https://example.com/vdjvdjvndjnvjdn.html")["max_consonant_run_path"],
            10.0,
        )


if __name__ == "__main__":
    unittest.main()
