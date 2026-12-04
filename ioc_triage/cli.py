import argparse
import os
import sys

try:
    from dotenv import load_dotenv
except ImportError:
    def load_dotenv():
        return False

from .detector import classify_ioc, load_iocs_from_file
from .mock_data import get_mock_enrichment
from .providers import ThreatIntelClient
from .report import format_terminal_summary, generate_markdown_report, write_json_report
from .scoring import calculate_risk


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="ioc-triage",
        description="Enrich IPs, domains, URLs, and file hashes across Threat Intel feeds for Tier-1 SOC triage.",
    )
    parser.add_argument(
        "indicators",
        nargs="*",
        help="One or more IOCs (supports defanged values like 1.2.3[.]4 or hxxps://...).",
    )
    parser.add_argument(
        "-f", "--file",
        help="Path to a text file containing one IOC per line.",
    )
    parser.add_argument(
        "-m", "--markdown",
        help="Write a Markdown triage note to the specified path.",
    )
    parser.add_argument(
        "-j", "--json",
        help="Write raw enrichment results as JSON to the specified path.",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.0,
        help="Delay in seconds between API requests (useful for VT free tier limits).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes in terminal output.",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run offline with built-in sample TI payloads (no API keys required).",
    )
    return parser.parse_args(argv)


def main(argv=None) -> int:
    load_dotenv()
    args = parse_args(argv)

    raw_iocs = list(args.indicators)
    if args.file:
        if not os.path.isfile(args.file):
            print(f"Error: file not found: {args.file}", file=sys.stderr)
            return 1
        raw_iocs.extend(load_iocs_from_file(args.file))

    if not raw_iocs:
        print("Error: provide at least one indicator or pass --file <path>.", file=sys.stderr)
        return 1

    # Deduplicate while preserving input order
    seen = set()
    unique_iocs = []
    for item in raw_iocs:
        if item not in seen:
            seen.add(item)
            unique_iocs.append(item)

    vt_key = os.getenv("VT_API_KEY") or None
    abuse_key = os.getenv("ABUSEIPDB_API_KEY") or None
    otx_key = os.getenv("OTX_API_KEY") or None

    if not args.demo and not any([vt_key, abuse_key, otx_key]):
        print(
            "Warning: no API keys found in environment or .env file. "
            "Set VT_API_KEY / ABUSEIPDB_API_KEY / OTX_API_KEY, or run with --demo.",
            file=sys.stderr,
        )

    client = ThreatIntelClient(
        vt_key=vt_key,
        abuseipdb_key=abuse_key,
        otx_key=otx_key,
        delay=args.delay,
    )

    records = []
    for raw in unique_iocs:
        parsed = classify_ioc(raw)

        if parsed.is_private or parsed.ioc_type == "unknown":
            sources = {}
        elif args.demo:
            sources = get_mock_enrichment(parsed.value, parsed.ioc_type)
        else:
            sources = client.enrich(parsed.value, parsed.ioc_type)

        triage = calculate_risk(parsed.ioc_type, sources, is_private=parsed.is_private)

        records.append({
            "raw": parsed.raw,
            "value": parsed.value,
            "ioc_type": parsed.ioc_type,
            "is_private": parsed.is_private,
            "sources": sources,
            "triage": triage,
        })

    print(format_terminal_summary(records, use_color=not args.no_color))

    if args.markdown:
        md = generate_markdown_report(records, demo_mode=args.demo)
        with open(args.markdown, "w", encoding="utf-8") as f:
            f.write(md)
        print(f"\nSaved Markdown triage note to {args.markdown}")

    if args.json:
        write_json_report(records, args.json)
        print(f"Saved JSON report to {args.json}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
