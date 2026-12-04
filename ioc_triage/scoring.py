from typing import Any


def calculate_risk(ioc_type: str, sources: dict[str, Any], is_private: bool = False) -> dict[str, Any]:
    """Compute a 0-100 triage score and recommended SOC action from source outputs."""
    if is_private:
        return {
            "score": 0,
            "verdict": "SKIPPED",
            "reasons": ["Internal/private IP address"],
            "action": "Investigate internally via SIEM/EDR/DHCP logs; do not submit to public TI feeds.",
        }

    if ioc_type == "unknown":
        return {
            "score": 0,
            "verdict": "INVALID",
            "reasons": ["Indicator format not recognized"],
            "action": "Verify input syntax and re-run.",
        }

    score = 0
    reasons = []

    vt = sources.get("virustotal")
    if vt and "error" not in vt and not vt.get("not_found"):
        mal = vt.get("malicious", 0)
        susp = vt.get("suspicious", 0)
        total = vt.get("total_engines", 0)

        if mal >= 10:
            score += 65
            reasons.append(f"VirusTotal: {mal}/{total} malicious detections")
        elif mal >= 3:
            score += 45
            reasons.append(f"VirusTotal: {mal}/{total} malicious detections")
        elif mal >= 1:
            score += 20
            reasons.append(f"VirusTotal: {mal}/{total} malicious detections")

        if susp >= 2:
            score += 10
            reasons.append(f"VirusTotal: {susp} suspicious flags")

    abuse = sources.get("abuseipdb")
    if abuse and "error" not in abuse and not abuse.get("not_found"):
        conf = abuse.get("abuse_confidence_score", 0)
        reports = abuse.get("total_reports", 0)
        if conf >= 75:
            score += 35
            reasons.append(f"AbuseIPDB: {conf}% confidence ({reports} reports)")
        elif conf >= 30:
            score += 20
            reasons.append(f"AbuseIPDB: {conf}% confidence ({reports} reports)")
        elif conf > 0:
            score += 5
            reasons.append(f"AbuseIPDB: {conf}% confidence ({reports} reports)")

        if abuse.get("is_tor"):
            score += 10
            reasons.append("AbuseIPDB: Known Tor exit node")

    otx = sources.get("otx")
    if otx and "error" not in otx and not otx.get("not_found"):
        pulses = otx.get("pulse_count", 0)
        if pulses >= 15:
            score += 20
            reasons.append(f"OTX: Referenced in {pulses} threat pulses")
        elif pulses >= 3:
            score += 10
            reasons.append(f"OTX: Referenced in {pulses} threat pulses")

    score = min(score, 100)

    if not sources:
        verdict = "UNENRICHED"
        action = "No API keys configured for this indicator type. Check .env settings."
    elif score >= 65:
        verdict = "MALICIOUS"
        action = _recommended_action(ioc_type, malicious=True)
    elif score >= 25:
        verdict = "SUSPICIOUS"
        action = _recommended_action(ioc_type, malicious=False)
    else:
        verdict = "BENIGN"
        action = "Low risk based on current OSINT. Correlate with local context before closing."

    if not reasons and verdict == "BENIGN":
        reasons.append("No significant malicious indicators across queried feeds")

    return {
        "score": score,
        "verdict": verdict,
        "reasons": reasons,
        "action": action,
    }


def _recommended_action(ioc_type: str, malicious: bool) -> str:
    if malicious:
        if ioc_type == "ip":
            return "Escalate to Tier-2. Search firewall/proxy logs for internal connections and block at perimeter if unauthorized."
        if ioc_type in ("domain", "url"):
            return "Escalate to Tier-2. Check DNS/proxy logs for affected endpoints and submit domain/URL for blocking."
        return "Escalate to Tier-2. Hunt for hash across EDR telemetry, isolate affected hosts, and collect forensic artifacts."
    else:
        if ioc_type == "ip":
            return "Review connection context (ports, volume, direction) in SIEM and verify if traffic matches expected business activity."
        if ioc_type in ("domain", "url"):
            return "Inspect WHOIS/domain age and check proxy logs to determine if user accessed the resource."
        return "Check file path, parent process, and signer info in EDR before escalating."
