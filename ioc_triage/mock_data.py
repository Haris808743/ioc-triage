"""Offline responses for --demo mode so the tool can be tested without API keys."""

MOCK_RESPONSES = {
    "185.220.101.1": {
        "virustotal": {
            "malicious": 14,
            "suspicious": 3,
            "harmless": 62,
            "undetected": 14,
            "total_engines": 93,
            "reputation": -42,
            "asn": 205100,
            "as_owner": "F3 Netze e.V.",
            "country": "DE",
        },
        "abuseipdb": {
            "abuse_confidence_score": 100,
            "total_reports": 482,
            "country_code": "DE",
            "isp": "F3 Netze e.V.",
            "usage_type": "Data Center/Web Hosting/Transit",
            "is_tor": True,
            "last_reported_at": "2026-11-28T14:22:09+00:00",
        },
        "otx": {
            "pulse_count": 37,
            "tags": ["tor-exit", "ssh-bruteforce", "scanner"],
        },
    },
    "8.8.8.8": {
        "virustotal": {
            "malicious": 0,
            "suspicious": 0,
            "harmless": 74,
            "undetected": 19,
            "total_engines": 93,
            "reputation": 540,
            "asn": 15169,
            "as_owner": "GOOGLE",
            "country": "US",
        },
        "abuseipdb": {
            "abuse_confidence_score": 0,
            "total_reports": 2,
            "country_code": "US",
            "isp": "Google LLC",
            "usage_type": "Content Delivery Network",
            "is_tor": False,
            "last_reported_at": "2026-10-03T08:11:00+00:00",
        },
        "otx": {
            "pulse_count": 0,
            "tags": [],
        },
    },
    "https://login-verify-update.xyz/auth": {
        "virustotal": {
            "malicious": 9,
            "suspicious": 2,
            "harmless": 58,
            "undetected": 24,
            "total_engines": 93,
            "reputation": -18,
        },
    },
    "github.com": {
        "virustotal": {
            "malicious": 0,
            "suspicious": 0,
            "harmless": 71,
            "undetected": 22,
            "total_engines": 93,
            "reputation": 900,
        },
        "otx": {
            "pulse_count": 1,
            "tags": ["benign-hosting"],
        },
    },
    "44d88612fea8a8f36de82e1278abb02f": {
        "virustotal": {
            "malicious": 61,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 11,
            "total_engines": 72,
            "reputation": -120,
            "meaningful_name": "eicar.com",
            "type_description": "Text",
            "threat_label": "test.eicar",
        },
        "otx": {
            "pulse_count": 112,
            "tags": ["eicar", "test-file"],
        },
    },
}


def get_mock_enrichment(value: str, ioc_type: str) -> dict:
    if value in MOCK_RESPONSES:
        return MOCK_RESPONSES[value]
    return {
        "virustotal": {
            "malicious": 0,
            "suspicious": 1,
            "harmless": 55,
            "undetected": 30,
            "total_engines": 86,
            "reputation": 0,
        },
        "otx": {
            "pulse_count": 0,
            "tags": [],
        },
    }
