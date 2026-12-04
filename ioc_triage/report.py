import json
from datetime import datetime, timezone
from typing import Any
from .detector import defang


COLORS = {
    "MALICIOUS": "\033[91m",   # Red
    "SUSPICIOUS": "\033[93m",  # Yellow
    "BENIGN": "\033[92m",      # Green
    "SKIPPED": "\033[96m",     # Cyan
    "INVALID": "\033[90m",     # Gray
    "UNENRICHED": "\033[95m",  # Magenta
    "RESET": "\033[0m",
}


def format_terminal_summary(records: list[dict[str, Any]], use_color: bool = True) -> str:
    lines = []
    header = f"{'INDICATOR':<42} {'TYPE':<8} {'SCORE':<7} {'VERDICT':<12} KEY FINDINGS"
    lines.append(header)
    lines.append("-" * 110)

    for rec in records:
        verdict = rec["triage"]["verdict"]
        score = f"{rec['triage']['score']}/100"
        indicator = rec["value"]
        if len(indicator) > 40:
            indicator = indicator[:37] + "..."

        finding = rec["triage"]["reasons"][0] if rec["triage"]["reasons"] else "-"

        if use_color and verdict in COLORS:
            v_str = f"{COLORS[verdict]}{verdict:<12}{COLORS['RESET']}"
        else:
            v_str = f"{verdict:<12}"

        lines.append(f"{indicator:<42} {rec['ioc_type']:<8} {score:<7} {v_str} {finding}")

    lines.append("")
    mal_count = sum(1 for r in records if r["triage"]["verdict"] == "MALICIOUS")
    susp_count = sum(1 for r in records if r["triage"]["verdict"] == "SUSPICIOUS")
    lines.append(
        f"Total processed: {len(records)} | Malicious: {mal_count} | Suspicious: {susp_count}"
    )
    return "\n".join(lines)


def generate_markdown_report(records: list[dict[str, Any]], demo_mode: bool = False) -> str:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# SOC Tier-1 IOC Triage Note",
        "",
        f"- **Generated:** {timestamp}",
        f"- **Indicators Reviewed:** {len(records)}",
    ]
    if demo_mode:
        lines.append("- **Data Source Mode:** Demo (offline sample payloads)")
    lines.append("")
    lines.append("## Summary Table")
    lines.append("")
    lines.append("| Indicator (Defanged) | Type | Score | Verdict | Recommended Action |")
    lines.append("| :--- | :--- | :---: | :--- | :--- |")

    for rec in records:
        safe_val = defang(rec["value"]) if rec["ioc_type"] in ("ip", "domain", "url") else rec["value"]
        triage = rec["triage"]
        lines.append(
            f"| `{safe_val}` | {rec['ioc_type']} | {triage['score']}/100 | **{triage['verdict']}** | {triage['action']} |"
        )

    lines.append("")
    lines.append("## Enrichment Details")
    lines.append("")

    for rec in records:
        safe_val = defang(rec["value"]) if rec["ioc_type"] in ("ip", "domain", "url") else rec["value"]
        triage = rec["triage"]
        lines.append(f"### `{safe_val}` ({rec['ioc_type'].upper()} - {triage['verdict']})")
        lines.append("")
        lines.append(f"- **Risk Score:** {triage['score']}/100")
        lines.append(f"- **Next Step:** {triage['action']}")

        if triage["reasons"]:
            lines.append("- **Findings:**")
            for reason in triage["reasons"]:
                lines.append(f"  - {reason}")

        sources = rec.get("sources", {})
        if "abuseipdb" in sources and "error" not in sources["abuseipdb"]:
            ab = sources["abuseipdb"]
            isp = ab.get("isp") or "Unknown"
            cc = ab.get("country_code") or "N/A"
            lines.append(f"- **Network Info:** ISP `{isp}` ({cc}), Usage: {ab.get('usage_type') or 'N/A'}")

        if "virustotal" in sources and "error" not in sources["virustotal"]:
            vt = sources["virustotal"]
            if vt.get("threat_label"):
                lines.append(f"- **VT Threat Label:** `{vt['threat_label']}`")
            if vt.get("as_owner"):
                lines.append(f"- **ASN Owner:** {vt['as_owner']} (AS{vt.get('asn')})")

        if "otx" in sources and "error" not in sources["otx"]:
            tags = sources["otx"].get("tags", [])
            if tags:
                lines.append(f"- **OTX Tags:** {', '.join(tags)}")

        lines.append("")

    return "\n".join(lines)


def write_json_report(records: list[dict[str, Any]], output_path: str) -> None:
    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "count": len(records),
        "results": records,
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
