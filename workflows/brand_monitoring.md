# Workflow: Brand & Fraud Protection Monitoring

## Objective
Detect and remediate digital fraud targeting Morgan State University — including typosquatting domains, phishing sites, social media impersonation, and fraudulent mobile apps.

## Trigger
- Scheduled: Every 60 minutes (`brand_agent.run_cycle`)
- On-demand: `POST /scan/trigger` with `scan_type=BRAND`

## Required Inputs
- `TARGET_DOMAIN=morgan.edu`
- `TARGET_ORG_NAME=Morgan State University`
- `VIRUSTOTAL_API_KEY` (4 req/min free tier)
- Twitter Bearer Token (optional, set `TWITTER_BEARER_TOKEN` in `.env`)

## Execution Sequence

### Step 1 — Lookalike Domain Enumeration
**Tool:** `tools/brand/domain_lookalike.py::find_lookalike_domains`
- Generate typosquatting variants: character substitutions, adjacent key typos, prefix/suffix additions, TLD swaps, homoglyphs
- Async DNS resolution in batches of 50 — filter to confirmed resolving domains only
- Fetch RDAP registration data (registrar, registration date) for confirmed domains
- **Flag as CRITICAL** if domain resolves to an IP (active phishing infrastructure)
- **Flag as MEDIUM** if domain is registered but not resolving

### Step 2 — Phishing URL Detection
**Tool:** `tools/brand/phishing_detect.py::check_phishing`
- VirusTotal domain reputation check (4 req/min free; throttle accordingly)
- PhishTank public data feed search for `morgan.edu` URLs
- Any confirmed phishing URL → CRITICAL alert
- **Rate limit:** Queue VirusTotal calls with 15s delay between requests

### Step 3 — Social Media Monitoring
**Tool:** `tools/brand/social_media_monitor.py::scan_social_media`
- Twitter/X API v2 search for `"morgan state university"` non-retweet mentions
- Flag accounts not verified as official University accounts
- Configure `TWITTER_BEARER_TOKEN` for API access
- **LinkedIn/Facebook:** No programmatic API available; add manual monitoring to CISO weekly review

### Step 4 — App Store Monitoring
**Tool:** `tools/brand/app_store_monitor.py::scan_app_stores`
- Apple App Store: iTunes Search API (free, no auth)
- Google Play: Public search scraping
- Flag any app with "morgan" in name not published by official developer account
- Cross-reference bundle IDs against known official apps list

### Step 5 — Alert Deduplication
**Agent:** `agents/brand_agent.py::_record_brand_alert`
- Dedup by `alert_type + lookalike_domain` for open (unresolved) alerts
- Prevents re-alerting on the same lookalike domain every hour

### Step 6 — Takedown Workflow Initiation
**Tool:** `tools/brand/takedown_workflow.py::initiate_takedown`
- Automatically triggered for CRITICAL severity alerts
- Generates formatted abuse report for:
  - Domain registrar (via registrar abuse contact from RDAP)
  - Hosting provider (via IP WHOIS abuse contact)
  - ICANN UDRP if registrar unresponsive after 72 hours
- Evidence package: RDAP data, screenshot, DNS resolution, VirusTotal report
- **Manual step:** Email abuse report to registrar abuse contact
- Track status via `brand_alerts.takedown_status`

## Takedown Status Lifecycle
```
PENDING → SUBMITTED → IN_PROGRESS → RESOLVED
                              ↓
                            FAILED (escalate to ICANN/APWG)
```

## Expected Outputs
- New records in `brand_alerts` table
- SSE + email alerts for CRITICAL findings
- Abuse reports generated for CRITICAL lookalike domains
- Takedown status tracking in database

## Error Handling
- VirusTotal 429 rate limit: skip this cycle, retry in 15 minutes
- DNS resolution timeout: mark as `resolves=False`, continue
- App store scraping blocked: log and skip; retry next cycle

## Known Constraints
- LinkedIn and Facebook have no public API for brand monitoring — manual review recommended
- Google Play scraping may break if Google changes page structure — monitor for errors
- VirusTotal free tier: 4 req/min — limits to ~240 URLs/hour; upgrade to paid for higher coverage
- RDAP responses vary by registrar; some registrars redact registration dates
- Homoglyph (Cyrillic lookalike) detection works for ASCII targets; extend for unicode TLDs as needed
