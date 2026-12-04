# ioc-triage

Command-line tool to automate Tier-1 SOC indicator enrichment across **VirusTotal**, **AbuseIPDB**, and **AlienVault OTX**.

I built this to cut down on switching between multiple browser tabs during alert triage. Feed it a single indicator or a text file from an alert queue and it checks the configured threat intel APIs, calculates a risk score, and writes a defanged Markdown note ready to paste into a ticket.

## Features

- Auto-detects IPv4, IPv6, domains, URLs, MD5, SHA1, and SHA256 hashes.
- Refangs pasted indicators (`185[.]220[.]101[.]1`, `hxxps://...`) before querying APIs and defangs them again in Markdown reports.
- Skips internal/RFC1918 IPs (`10.x.x.x`, `192.168.x.x`, etc.) so private addresses are never sent to external threat feeds.
- Aggregates VirusTotal v3, AbuseIPDB v2, and AlienVault OTX results into a 0-100 score and verdict (`BENIGN`, `SUSPICIOUS`, `MALICIOUS`).
- Exports clean Markdown triage notes (`-m`) and raw JSON (`-j`).
- Includes an offline `--demo` mode using sample payloads so you can test the full workflow without API keys.

## Setup

```bash
git clone https://github.com/<your-username>/ioc-triage.git
cd ioc-triage

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Copy `.env.example` to `.env` and add whichever free API keys you have (you do not need all three; any blank provider is skipped):

```bash
cp .env.example .env
```

```env
VT_API_KEY=your_virustotal_key
ABUSEIPDB_API_KEY=your_abuseipdb_key
OTX_API_KEY=your_otx_key
```

## Usage

Run offline demo against the bundled sample list:

```bash
python3 -m ioc_triage.cli -f sample_iocs.txt --demo -m triage_note.md
```

Check individual indicators live:

```bash
python3 -m ioc_triage.cli 185[.]220[.]101[.]1 44d88612fea8a8f36de82e1278abb02f
```

Batch-process a file and export both Markdown and JSON (with a delay for VirusTotal's 4 req/min free tier):

```bash
python3 -m ioc_triage.cli -f sample_iocs.txt --delay 15 -m report.md -j report.json
```

## Example Output

```text
INDICATOR                                  TYPE     SCORE   VERDICT      KEY FINDINGS
--------------------------------------------------------------------------------------------------------------
185.220.101.1                              ip       100/100 MALICIOUS    VirusTotal: 14/93 malicious detections
8.8.8.8                                    ip       0/100   BENIGN       No significant malicious indicators across queried feeds
192.168.1.45                               ip       0/100   SKIPPED      Internal/private IP address
https://login-verify-update.xyz/auth       url      55/100  SUSPICIOUS   VirusTotal: 9/93 malicious detections
github.com                                 domain   0/100   BENIGN       No significant malicious indicators across queried feeds
44d88612fea8a8f36de82e1278abb02f           md5      85/100  MALICIOUS    VirusTotal: 61/72 malicious detections

Total processed: 6 | Malicious: 2 | Suspicious: 1
```

## Scoring Breakdown

| Signal | Points |
| :--- | :---: |
| VirusTotal >= 10 malicious engines | +65 |
| VirusTotal 3-9 malicious engines | +45 |
| VirusTotal 1-2 malicious engines | +20 |
| VirusTotal >= 2 suspicious flags | +10 |
| AbuseIPDB confidence >= 75% | +35 |
| AbuseIPDB confidence 30-74% | +20 |
| AbuseIPDB Tor exit node flag | +10 |
| AlienVault OTX >= 15 pulses | +20 |
| AlienVault OTX 3-14 pulses | +10 |

Scores are capped at `100`:
- **65-100:** `MALICIOUS`
- **25-64:** `SUSPICIOUS`
- **0-24:** `BENIGN`

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## Limitations & Next Steps

- Free-tier VirusTotal enforces 4 requests/minute; use `--delay 15` on larger IOC lists.
- Planned additions: local SQLite cache to avoid re-querying recent IOCs, and WHOIS domain age checks for newly registered phishing domains.
