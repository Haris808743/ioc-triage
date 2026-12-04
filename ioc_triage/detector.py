import ipaddress
import re
from dataclasses import dataclass
from typing import Optional

HASH_PATTERNS = {
    "md5": re.compile(r"^[a-fA-F0-9]{32}$"),
    "sha1": re.compile(r"^[a-fA-F0-9]{40}$"),
    "sha256": re.compile(r"^[a-fA-F0-9]{64}$"),
}

URL_PATTERN = re.compile(r"^https?://[^\s/$.?#].[^\s]*$", re.IGNORECASE)
DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)


@dataclass
class ParsedIOC:
    raw: str
    value: str
    ioc_type: str
    is_private: bool = False
    note: Optional[str] = None


def refang(indicator: str) -> str:
    """Convert common defanged formats back to raw values for API lookup."""
    s = indicator.strip()
    s = re.sub(r"^hxxps://", "https://", s, flags=re.IGNORECASE)
    s = re.sub(r"^hxxp://", "http://", s, flags=re.IGNORECASE)
    s = s.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    s = s.replace("[:]", ":")
    return s


def defang(indicator: str) -> str:
    """Make IOCs safe to paste into tickets or emails."""
    s = indicator.strip()
    if s.lower().startswith("https://"):
        s = "hxxps://" + s[8:]
    elif s.lower().startswith("http://"):
        s = "hxxp://" + s[7:]
    return s.replace(".", "[.]")


def classify_ioc(raw_indicator: str) -> ParsedIOC:
    cleaned = refang(raw_indicator)

    # Check IP first (IPv4 and IPv6)
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        is_priv = (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_reserved
            or ip_obj.is_link_local
            or ip_obj.is_multicast
        )
        note = "Non-routable/internal IP; skipped external lookup" if is_priv else None
        return ParsedIOC(
            raw=raw_indicator.strip(),
            value=str(ip_obj),
            ioc_type="ip",
            is_private=is_priv,
            note=note,
        )
    except ValueError:
        pass

    for hash_type, pattern in HASH_PATTERNS.items():
        if pattern.match(cleaned):
            return ParsedIOC(
                raw=raw_indicator.strip(),
                value=cleaned.lower(),
                ioc_type=hash_type,
            )

    if URL_PATTERN.match(cleaned):
        return ParsedIOC(
            raw=raw_indicator.strip(),
            value=cleaned,
            ioc_type="url",
        )

    if DOMAIN_PATTERN.match(cleaned):
        return ParsedIOC(
            raw=raw_indicator.strip(),
            value=cleaned.lower(),
            ioc_type="domain",
        )

    return ParsedIOC(
        raw=raw_indicator.strip(),
        value=cleaned,
        ioc_type="unknown",
        note="Unrecognized indicator format",
    )


def load_iocs_from_file(filepath: str) -> list[str]:
    indicators = []
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            indicators.append(line)
    return indicators
