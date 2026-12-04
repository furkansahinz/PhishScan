# PhishFind

A local dashboard and CLI for discovering, enriching, and prioritizing domains that may impersonate a protected brand. Review candidates from Certificate Transparency logs, lookalike domain generation, and public threat feeds in one place.

![PhishFind results dashboard with fictional test data captured from the running application](docs/results-real.jpg)

> These screenshots were captured from the running application. The `.test` domains and risk scores shown are fictional documentation data; they do not contain real scan results or API keys.

## Features

- **Discovery:** crt.sh, dnstwist, OpenPhish, URLhaus, and the urlscan.io search index when an API key is configured.
- **Enrichment:** DNS, WHOIS/RDAP, and optional VirusTotal and AbuseIPDB signals.
- **Prioritization:** evaluates brand relevance and malicious activity signals separately, then sorts candidates by risk level.
- **Review:** filters, candidate details, CSV export, and an allowlist.
- **Optional analysis:** Gemini assessment of brand impersonation using page signals from existing urlscan results.

The application does not send direct HTTP/HTTPS requests to candidate sites. **Submitting new scans to urlscan.io is disabled**; it only reads existing search results and result IDs. It does not automatically take down or block sites.

## Requirements

- Python 3.13 (the version used for validation)
- Internet access for external discovery and enrichment sources
- An available `127.0.0.1:8000` port for the local dashboard

## Quick start

After downloading the repository, run these commands from the project directory:

```bash
cd Phishscan
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

On Windows PowerShell, create the virtual environment with `py -3.13 -m venv .venv` and activate it with `.venv\Scripts\Activate.ps1`. Then run the same `pip` and `uvicorn` commands. Use `Copy-Item .env.example .env` instead of `cp`.

Dashboard: **[http://127.0.0.1:8000](http://127.0.0.1:8000)** · API docs: **[http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)** · Health check: `/api/health`

On first launch, the application creates an empty SQLite database at `data/phishscan.db`. An empty dashboard is expected until you configure a target and run a scan.

## First scan

1. In **Target & Brand**, save the domain you want to protect, keywords of at least four characters, and brand names.
2. Start discovery from **Scan**. Runtime depends on external source availability and rate limits.
3. On **Results**, filter candidates by risk, DNS status, and source, then inspect their details.
4. Add false positives to the allowlist. Export a CSV when needed.

![Target and brand profile with fictional test data captured from the running application](docs/target-real.jpg)

### Candidate details

Select a candidate to view its risk components, sources, DNS status, and available evidence. The URLScan and LLM fields are empty in the example below because those services were not used for the sample records.

![Candidate details with fictional test data captured from the running application](docs/detail-real.jpg)

## Configuration

The `.env` file holds optional integration keys. Integrations without keys are skipped; discovery sources that require no keys remain available. You can also add keys in the dashboard under **Settings**.

| Variable | Purpose |
| --- | --- |
| `VIRUSTOTAL_API_KEY` | VirusTotal domain signals |
| `ABUSEIPDB_API_KEY` | IP reputation |
| `URLSCAN_API_KEY` | Search and read existing urlscan.io results |
| `GEMINI_API_KEY` | Optional brand analysis; provider quotas or charges may apply |
| `GEMINI_MODEL` | Model name to use |
| `ALERT_WEBHOOK_URL` | Webhook for risk alerts |
| `ALERT_MIN_LEVEL` | Alert threshold: `critical`, `high`, or `medium` |

**Privacy:** `.env`, the database, runtime screenshots, logs, and virtual environments are ignored by Git. Do not put real keys in the README, issues, or screenshots. The dashboard has no user authentication; run the server on the local address shown above.

## CLI scans

```bash
python scan.py
python scan.py --target-id 1
python scan.py --trigger cron
```

The scan frequency field in the dashboard is informational. Use your operating system's scheduler for recurring scans. Example Linux cron entry:

```cron
0 9,21 * * * cd /path/to/Phishscan && /path/to/Phishscan/.venv/bin/python scan.py --trigger cron >> /path/to/Phishscan/data/scan.log 2>&1
```

## Project structure

| Path | Purpose |
| --- | --- |
| `app/static/` | Dashboard interface |
| `app/api/` | FastAPI endpoints |
| `app/services/discovery/` | Candidate discovery |
| `app/services/enrichment/` | DNS, WHOIS/RDAP, and reputation signals |
| `app/services/pipeline.py` | Shared scan workflow |
| `app/services/risk_scorer.py` | Risk scoring |
| `scan.py` | CLI entry point |
| `data/` | Local runtime data; excluded from Git |

Run tests with `python -m unittest discover -s tests -q`.
