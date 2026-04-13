# Workflow: EASM Discovery Cycle

## Objective
Continuously enumerate all internet-facing assets attributable to Morgan State University, enrich them with technology and vulnerability context, and maintain a live risk-scored inventory.

## Trigger
- Scheduled: Nightly full sweep at 02:00 UTC (`easm_agent.run_full_scan`)
- Scheduled: Hourly delta at :00 every hour (`easm_agent.run_delta_scan`)
- On-demand: `POST /scan/trigger` with `scan_type=FULL` or `DELTA`

## Required Inputs
- `TARGET_DOMAIN=morgan.edu`
- `SHODAN_API_KEY`, `CENSYS_API_ID`, `CENSYS_API_SECRET` (optional but recommended)
- `SECURITYTRAILS_API_KEY` (optional for passive DNS enrichment)

## Execution Sequence

### Step 1 — Certificate Transparency Log Poll
**Tool:** `tools/dns/ct_log_monitor.py::fetch_ct_subdomains`
- Query crt.sh for all certs issued to `*.morgan.edu`
- Parse SANs and name_value fields
- Output: Set of subdomain strings
- **Rate limit:** No auth required; poll every 5 minutes at most; use etag caching

### Step 2 — DNS Enumeration
**Tool:** `tools/dns/dns_enum.py::enumerate_dns`
- Resolve A/CNAME records for root domain and CT-discovered subdomains
- Optionally enrich with SecurityTrails passive DNS (50 req/day free tier)
- Output: List of {type, value, domain, ip, record_type}

### Step 3 — DNS Brute-Force (Full scan only)
**Tool:** `tools/dns/dns_brute.py::brute_force_subdomains`
- Use 10M wordlist (replace `backend/tools/dns/wordlist.txt` in production)
- Async batches of 100 concurrent DNS resolvers
- Output: Set of confirmed live subdomains

### Step 4 — Passive IP Intelligence
**Tool:** `tools/ip/shodan_client.py::query_shodan`
- Search Shodan for all hosts with `hostname:morgan.edu`
- Extract ports, tech_stack, CVEs, max CVSS score
- **Rate limit:** 1 req/sec; Shodan API key required ($49/mo)
- Also run `tools/ip/censys_client.py::search_hosts` (250 free/mo)

### Step 5 — Web Fingerprinting
**Tool:** `tools/web/fingerprint.py::fingerprint_assets`
- HTTP/HTTPS connect to each discovered subdomain
- Detect: Apache/nginx, PHP, WordPress, Drupal, Banner/Ellucian, PeopleSoft, Blackboard
- Output: {tech_stack, open_ports}
- **Timeout:** 10s per host; skip on connection failure

### Step 6 — Admin Panel Detection (Full scan only)
**Tool:** `tools/web/admin_panel_detect.py::detect_admin_panels`
- Check known admin paths (/phpmyadmin, /wp-admin, /jenkins, etc.)
- Flag any accessible panels (HTTP 200) as Critical risk

### Step 7 — SSL/TLS Certificate Analysis
**Tool:** `tools/ssl/cert_analyzer.py::analyze_certificate`
- Connect on port 443 and extract cert metadata
- Check: expiry, weak ciphers (RC4/3DES/DES), TLS protocol version, SANs
- Assign TLS grade: A+(TLS1.3) → F(weak/broken)
- **Alert thresholds:** expiry ≤ 30 days = MEDIUM; ≤ 7 days = HIGH

### Step 8 — Risk Scoring
**Agent:** `agents/risk_agent.py::RiskAgent.score_and_tier`
- Compute weighted 0–100 score per asset
- Weights: CVSS 30% | Exposure 20% | Criticality 20% | Config 15% | Threat 10% | Cert 5%
- Tier assignment: Critical ≥85 | High ≥65 | Medium ≥40 | Low ≥0

### Step 9 — Shadow IT Detection
**Service:** `services/shadow_it_service.py`
- Cross-reference all discovered assets vs. authorized CMDB
- Assets with no `owner_dept` → flagged `is_shadow_it=True`, `cmdb_status=SHADOW_IT`

### Step 10 — Alert Dispatch
**Service:** `services/alert_service.py::dispatch_alert`
- Any asset with `risk_tier=CRITICAL` → immediate SSE + email alert
- Exposed admin panels (HTTP 200) → CRITICAL alert

## Expected Outputs
- Updated `assets` table in PostgreSQL
- Updated `certificates` table
- Risk scores and tiers current on all assets
- Shadow IT assets flagged
- Critical/High asset alerts dispatched

## Error Handling
- Each step wrapped in try/except; errors logged and appended to `scan_jobs.errors`
- A failed step does not abort subsequent steps
- If Shodan rate-limited, back off 60s and retry once
- If DNS brute-force stalls, reduce concurrency batch from 100 to 25

## Known Constraints
- CT log scan may return stale records for decommissioned subdomains — always verify with DNS resolution
- Shodan data may be up to 30 days old for infrequently scanned IPs
- Web fingerprinting on all subdomains may take 20–45 minutes for large inventories
- SecurityTrails free tier: 50 API calls/day — use sparingly; cache results
