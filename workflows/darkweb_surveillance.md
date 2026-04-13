# Workflow: Dark Web Surveillance Cycle

## Objective
Monitor closed and semi-closed cybercriminal ecosystems for intelligence about Morgan State University — including credential exposures, ransomware targeting, data theft, and attack planning.

## Trigger
- Scheduled: Every 15 minutes (`darkweb_agent.run_cycle`)
- On-demand: `POST /scan/trigger` with `scan_type=DARKWEB`

## Required Inputs
- `TARGET_DOMAIN=morgan.edu`
- `TARGET_ORG_NAME=Morgan State University`
- `HIBP_API_KEY` (HaveIBeenPwned Enterprise)
- `GITHUB_TOKEN` (for GitHub Code Search)
- `TELEGRAM_BOT_TOKEN` (optional)

## Alert SLA
**Critical findings must generate alerts within 15 minutes of detection.**
Critical categories: `ADMIN_CREDENTIAL_LEAK`, `RANSOMWARE_TARGET`, `IAB_ACCESS_SALE`, `SENSITIVE_DATA_SALE`, `EXECUTIVE_TARGETING`

## Execution Sequence

### Step 1 — Paste Site Monitoring
**Tool:** `tools/darkweb/paste_monitor.py::scan_paste_sites`
- Keywords: `["morgan.edu", "@morgan.edu"]`
- Sources: Pastebin scraping API (requires Pro account for production)
- Detect credential patterns: email:password, password: fields
- Dedup by SHA-256 hash of content
- **Rate limit:** 30-minute polling intervals per site

### Step 2 — Ransomware Leak Site Monitoring
**Tool:** `tools/darkweb/ransomware_feed.py::check_ransomware_mentions`
- Query ransomware.live API for victims matching `morgan state`, `morganstate`, `morgan.edu`
- 50+ RaaS groups monitored via aggregator
- **Any match → CRITICAL alert within 15 minutes**
- **Rate limit:** Free public API; poll every 15 minutes

### Step 3 — Stealer Log Ingestion
**Tool:** `tools/darkweb/stealer_log_ingest.py::ingest_stealer_logs`
- Configure enterprise feeds (SpyCloud, Flare.io, Hudson Rock) in `STEALER_FEEDS`
- Filter for `@morgan.edu` email addresses
- Never store plaintext — SHA-256 hash only
- Score recency (1.0 = today → 0.0 at 365 days) and credibility by source
- Admin credentials (email contains: admin, vpn, domain, service) → CRITICAL

### Step 4 — GitHub Leak Scanning
**Tool:** `tools/darkweb/github_leak_scanner.py::scan_github_leaks`
- Run 3 search queries: `"morgan.edu" password`, `"morgan.edu" api_key`, `"@morgan.edu"`
- **Rate limit:** 10 req/min with token; limit to 3 queries per cycle
- Flag any results as HIGH severity

### Step 5 — HaveIBeenPwned Domain Check
**Tool:** `tools/darkweb/hibp_client.py::check_domain_breaches`
- Check `morgan.edu` domain against HIBP Enterprise breach database
- Returns list of breach events with date and data classes exposed
- Poll once per cycle; new breaches → HIGH alert

### Step 6 — Telegram Channel Monitoring
**Tool:** `tools/darkweb/telegram_monitor.py::monitor_channels`
- Add target channel usernames to `MONITORED_CHANNELS` list
- Requires Telegram Bot API token
- Match messages against watchlist keywords
- Private channels require MTProto (Telethon/Pyrogram) — out of scope for MVP

### Step 7 — Keyword Match & Deduplication
**Agent:** `agents/darkweb_agent.py::_record_alert`
- Hash `category:source:matched_value` → SHA-256
- Skip if hash already exists in `darkweb_alerts` table
- Prevents alert flood from repeated findings

### Step 8 — Alert Dispatch
**Service:** `services/alert_service.py::dispatch_alert`
- Critical categories → SSE + email + SIEM within 15 minutes
- High categories → SSE + email
- Medium/Low → SSE only

### Step 9 — Credential Processing
**Service:** `services/credential_service.py::process_credential_exposure`
- Upsert to `credential_exposures` table (hashed only)
- Score risk: recency (60% weight) + source credibility (40%)
- Notify University IT to initiate forced password reset via `POST /darkweb/credentials/{id}/reset`

## Expected Outputs
- New records in `darkweb_alerts` table
- New records in `credential_exposures` table
- Real-time SSE events for Critical/High findings
- Email alerts dispatched for Critical/High
- SIEM events exported (if configured)

## Error Handling
- Each step isolated; failure of one step does not abort others
- Log errors and continue cycle
- If HIBP returns 429 (rate limit): skip this cycle, retry next run
- If GitHub returns 403 (rate limit): skip remaining GitHub queries this cycle

## Known Constraints
- Pastebin scraping API requires Pro account ($50/mo) — basic scraping may be blocked
- Ransomware.live API is community-maintained and may have downtime
- Telegram private channel monitoring requires user-level MTProto access (not just bot token)
- Stealer log feeds require enterprise subscriptions (SpyCloud, Flare.io) — configure `STEALER_FEEDS` in the tool
- HIBP Enterprise API required for domain-level breach lookup (~$3.50/mo per domain)
