import unittest
from ioc_triage.detector import classify_ioc, defang, refang
from ioc_triage.scoring import calculate_risk


class TestDetector(unittest.TestCase):
    def test_refang_and_defang_ip(self):
        self.assertEqual(refang("185[.]220[.]101[.]1"), "185.220.101.1")
        self.assertEqual(defang("185.220.101.1"), "185[.]220[.]101[.]1")

    def test_refang_and_defang_url(self):
        self.assertEqual(
            refang("hxxps://bad-site[.]xyz/login"),
            "https://bad-site.xyz/login",
        )
        self.assertEqual(
            defang("https://bad-site.xyz/login"),
            "hxxps://bad-site[.]xyz/login",
        )

    def test_private_ip_detection(self):
        parsed = classify_ioc("192.168.10.5")
        self.assertEqual(parsed.ioc_type, "ip")
        self.assertTrue(parsed.is_private)

    def test_public_ip_detection(self):
        parsed = classify_ioc("8.8.8.8")
        self.assertEqual(parsed.ioc_type, "ip")
        self.assertFalse(parsed.is_private)

    def test_hashes(self):
        self.assertEqual(classify_ioc("44d88612fea8a8f36de82e1278abb02f").ioc_type, "md5")
        self.assertEqual(classify_ioc("a" * 40).ioc_type, "sha1")
        self.assertEqual(classify_ioc("b" * 64).ioc_type, "sha256")

    def test_domain_and_unknown(self):
        self.assertEqual(classify_ioc("example.com").ioc_type, "domain")
        self.assertEqual(classify_ioc("not an indicator").ioc_type, "unknown")


class TestScoring(unittest.TestCase):
    def test_private_ip_skipped(self):
        res = calculate_risk("ip", {}, is_private=True)
        self.assertEqual(res["verdict"], "SKIPPED")
        self.assertEqual(res["score"], 0)

    def test_malicious_scoring(self):
        sources = {
            "virustotal": {"malicious": 12, "suspicious": 1, "total_engines": 90},
            "abuseipdb": {"abuse_confidence_score": 95, "total_reports": 120, "is_tor": True},
        }
        res = calculate_risk("ip", sources)
        self.assertEqual(res["verdict"], "MALICIOUS")
        self.assertEqual(res["score"], 100)

    def test_benign_scoring(self):
        sources = {
            "virustotal": {"malicious": 0, "suspicious": 0, "total_engines": 90},
            "otx": {"pulse_count": 0, "tags": []},
        }
        res = calculate_risk("domain", sources)
        self.assertEqual(res["verdict"], "BENIGN")
        self.assertEqual(res["score"], 0)


if __name__ == "__main__":
    unittest.main()
