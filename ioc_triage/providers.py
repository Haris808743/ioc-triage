import base64
import time
from typing import Any, Optional
import requests


DEFAULT_TIMEOUT = 15


class ThreatIntelClient:
    def __init__(
        self,
        vt_key: Optional[str] = None,
        abuseipdb_key: Optional[str] = None,
        otx_key: Optional[str] = None,
        delay: float = 0.0,
    ):
        self.vt_key = vt_key
        self.abuseipdb_key = abuseipdb_key
        self.otx_key = otx_key
        self.delay = delay
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "ioc-triage-cli/1.0"})

    def _safe_get(self, url: str, headers: dict, params: Optional[dict] = None) -> dict[str, Any]:
        if self.delay > 0:
            time.sleep(self.delay)
        try:
            resp = self.session.get(url, headers=headers, params=params, timeout=DEFAULT_TIMEOUT)
            if resp.status_code == 429:
                return {"error": "Rate limit exceeded (HTTP 429)"}
            if resp.status_code == 404:
                return {"not_found": True}
            if resp.status_code in (401, 403):
                return {"error": f"Authentication failed (HTTP {resp.status_code})"}
            resp.raise_for_status()
            return resp.json()
        except requests.RequestException as exc:
            return {"error": str(exc)}

    def query_virustotal(self, value: str, ioc_type: str) -> Optional[dict[str, Any]]:
        if not self.vt_key:
            return None

        headers = {"x-apikey": self.vt_key}

        if ioc_type == "ip":
            endpoint = f"https://www.virustotal.com/api/v3/ip_addresses/{value}"
        elif ioc_type == "domain":
            endpoint = f"https://www.virustotal.com/api/v3/domains/{value}"
        elif ioc_type in ("md5", "sha1", "sha256"):
            endpoint = f"https://www.virustotal.com/api/v3/files/{value}"
        elif ioc_type == "url":
            # VT v3 requires unpadded URL-safe base64 for URL identifiers
            url_id = base64.urlsafe_b64encode(value.encode()).decode().strip("=")
            endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        else:
            return None

        raw = self._safe_get(endpoint, headers=headers)
        if "error" in raw or raw.get("not_found"):
            return raw

        attrs = raw.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        total = sum(stats.values()) if stats else 0

        result = {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "total_engines": total,
            "reputation": attrs.get("reputation", 0),
        }

        if ioc_type == "ip":
            result["asn"] = attrs.get("asn")
            result["as_owner"] = attrs.get("as_owner")
            result["country"] = attrs.get("country")
        elif ioc_type in ("md5", "sha1", "sha256"):
            result["meaningful_name"] = attrs.get("meaningful_name")
            result["type_description"] = attrs.get("type_description")
            result["threat_label"] = (
                attrs.get("popular_threat_classification", {}).get("suggested_threat_label")
            )

        return result

    def query_abuseipdb(self, value: str, ioc_type: str) -> Optional[dict[str, Any]]:
        if not self.abuseipdb_key or ioc_type != "ip":
            return None

        headers = {
            "Key": self.abuseipdb_key,
            "Accept": "application/json",
        }
        params = {"ipAddress": value, "maxAgeInDays": 90}
        raw = self._safe_get(
            "https://api.abuseipdb.com/api/v2/check",
            headers=headers,
            params=params,
        )
        if "error" in raw or raw.get("not_found"):
            return raw

        data = raw.get("data", {})
        return {
            "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
            "total_reports": data.get("totalReports", 0),
            "country_code": data.get("countryCode"),
            "isp": data.get("isp"),
            "usage_type": data.get("usageType"),
            "is_tor": data.get("isTor", False),
            "last_reported_at": data.get("lastReportedAt"),
        }

    def query_otx(self, value: str, ioc_type: str) -> Optional[dict[str, Any]]:
        if not self.otx_key:
            return None

        type_map = {
            "ip": "IPv4",
            "domain": "domain",
            "md5": "file",
            "sha1": "file",
            "sha256": "file",
        }
        section_type = type_map.get(ioc_type)
        if not section_type:
            return None

        if ioc_type == "ip" and ":" in value:
            section_type = "IPv6"

        endpoint = f"https://otx.alienvault.com/api/v1/indicators/{section_type}/{value}/general"
        headers = {"X-OTX-API-KEY": self.otx_key}
        raw = self._safe_get(endpoint, headers=headers)
        if "error" in raw or raw.get("not_found"):
            return raw

        pulse_info = raw.get("pulse_info", {})
        pulses = pulse_info.get("pulses", [])
        tags = []
        for p in pulses[:5]:
            for tag in p.get("tags", []):
                if tag not in tags:
                    tags.append(tag)

        return {
            "pulse_count": pulse_info.get("count", 0),
            "tags": tags[:8],
        }

    def enrich(self, value: str, ioc_type: str) -> dict[str, Any]:
        results = {}
        vt = self.query_virustotal(value, ioc_type)
        if vt is not None:
            results["virustotal"] = vt

        abuse = self.query_abuseipdb(value, ioc_type)
        if abuse is not None:
            results["abuseipdb"] = abuse

        otx = self.query_otx(value, ioc_type)
        if otx is not None:
            results["otx"] = otx

        return results
