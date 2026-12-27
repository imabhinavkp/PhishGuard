import unittest
from detector import analyze_url, is_valid_url


class TestPhishGuardDetector(unittest.TestCase):

    def test_valid_and_invalid_urls(self):
        self.assertTrue(is_valid_url("https://google.com"))
        self.assertTrue(is_valid_url("example.com"))
        self.assertFalse(is_valid_url("hello world"))
        self.assertFalse(is_valid_url("notalink"))
        self.assertFalse(is_valid_url(""))

    def test_safe_https_url(self):
        result = analyze_url("https://google.com")
        self.assertEqual(result["risk"], "Low Risk")
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["reasons"], [])

    def test_official_brand_subdomain_is_safe(self):
        # Official subdomains like mail.google.com should not trigger brand impersonation
        result = analyze_url("https://mail.google.com")
        self.assertEqual(result["risk"], "Low Risk")
        self.assertEqual(result["score"], 0)

    def test_unencrypted_http_url(self):
        result = analyze_url("http://example.com")
        self.assertEqual(result["risk"], "Medium Risk")
        self.assertEqual(result["score"], 2)

    def test_url_shortener_and_keyword(self):
        result = analyze_url("https://bit.ly/free-prize")
        self.assertEqual(result["risk"], "Medium Risk")
        self.assertEqual(result["score"], 3)

    def test_brand_impersonation_and_risky_tld(self):
        result = analyze_url("https://paypal-verify-account.xyz")
        self.assertEqual(result["risk"], "High Risk")
        self.assertEqual(result["score"], 6)

    def test_ip_address_and_at_symbol(self):
        result = analyze_url("http://google.com@192.168.1.5/login")
        self.assertEqual(result["risk"], "High Risk")
        self.assertGreaterEqual(result["score"], 4)

    def test_long_url_hyphens_and_subdomains(self):
        url = "https://login-secure-update-account.sub1.sub2.example.com/very/long/path/to/fake/page"
        result = analyze_url(url)
        self.assertEqual(result["risk"], "High Risk")
        self.assertEqual(result["score"], 5)

    def test_breakdown_and_meter_limits(self):
        result = analyze_url("https://paypal-verify-account.xyz/login")
        self.assertEqual(result["breakdown"]["protocol"], "HTTPS (Encrypted)")
        self.assertEqual(result["breakdown"]["domain"], "paypal-verify-account.xyz")
        self.assertEqual(result["breakdown"]["path"], "/login")
        self.assertTrue(10 <= result["meter_percent"] <= 100)


if __name__ == "__main__":
    unittest.main(verbosity=2)