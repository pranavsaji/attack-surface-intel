# Workflow: AI-Driven Vulnerability Intelligence

## Objective
Correlate discovered asset technology stacks against CVE databases, prioritize findings by CISA KEV and exploit availability, and generate AI-powered remediation playbooks tailored to the University's environment.

## Trigger
- Scheduled: Every 6 hours (`vuln_agent.refresh_feeds`)
- Triggered: When new asset with tech_stack is discovered
- On-demand: `POST /scan/trigger` with `scan_type=VULN`
- On-demand: `GET /vulns/{id}` (generates remediation if missing)

## Required Inputs
- Populated `assets.tech_stack` (from EASM web fingerprinting step)
- `ANTHROPIC_API_KEY` (Claude for remediation generation)
- NVD API: No key required (5 req/30s); optional API key for 50 req/30s

## Execution Sequence

### Step 1 — CISA KEV Catalog Update
**Tool:** `tools/vuln/cisa_kev_client.py::fetch_kev_catalog`
- Fetch full CISA KEV JSON feed (free, no API key)
- Returns set of CVE IDs currently in the catalog
- Update `vulnerabilities.in_cisa_kev = True` for all matching records
- **CISA KEV = actively exploited in the wild → immediate remediation required**

### Step 2 — Asset Tech Stack Extraction
**Agent:** `agents/vuln_agent.py::_correlate_assets`
- Query all assets where `tech_stack IS NOT NULL`
- For each product+version pair, run NVD CVE search

### Step 3 — NVD CVE Lookup
**Tool:** `tools/vuln/nvd_client.py::search_cves_for_product`
- Query NVD CVE API v2.0 by keyword (product + version)
- Extract: CVE ID, CVSS v3.1 score, vector, description, published date
- **Rate limit:** 5 req/30s without key; use asyncio.Semaphore(3) to throttle
- **If rate-limited (403):** sleep 32 seconds and retry

### Step 4 — Exploit Availability Check
**Tool:** `tools/vuln/exploitdb_client.py::check_exploit_availability`
- Query CIRCL CVE search for ExploitDB/PoC references
- Flag `exploit_available=True` if references contain "exploit-db", "packetstorm", or "github.com/exploit"
- High CVSS + exploit available + in KEV = highest priority

### Step 5 — Vulnerability Recording
**Agent:** `agents/vuln_agent.py::_record_vuln`
- Dedup by `asset_id + cve_id`
- Map CVSS to severity: ≥9.0=CRITICAL, ≥7.0=HIGH, ≥4.0=MEDIUM, <4.0=LOW
- Dispatch CRITICAL alert if CVSS ≥ 9.0 or in CISA KEV

### Step 6 — AI Remediation Generation (CVSS ≥ 7.0)
**Agent:** `agents/vuln_agent.py::generate_remediation`
**Model:** Claude claude-sonnet-4-6

**System prompt context:**
- University IT environment: Banner/Ellucian, PeopleSoft, Blackboard, Windows AD, Linux
- Structure: Summary | Affected Versions | Remediation Steps | Verification | References

**Input to Claude:**
```
CVE ID, CVSS Score/Vector, Description, In CISA KEV, Exploit Available, Asset context
```
- Remediation stored in `vulnerabilities.ai_remediation`
- Also indexed to ChromaDB collection `vulnerabilities` for chat RAG

### Step 7 — ServiceNow Ticket Creation
**Tool:** `tools/vuln/servicenow_client.py::create_incident`
- Triggered manually via `POST /vulns/{id}/ticket`
- Maps CVSS to urgency: ≥9.0=1(High), ≥7.0=2(Medium), <7.0=3(Low)
- Ticket includes: CVE ID, CVSS, description, AI remediation playbook
- Stores ticket number in `vulnerabilities.servicenow_ticket_id`

## Expected Outputs
- New/updated records in `vulnerabilities` table
- `in_cisa_kev` flags updated on all matching CVEs
- `ai_remediation` text generated for CVSS ≥ 7.0 findings
- ChromaDB `vulnerabilities` collection updated (RAG index)
- ServiceNow tickets for manually triggered cases
- CRITICAL alerts for CVSS ≥ 9.0 and KEV findings

## Priority Matrix

| CVSS | In KEV | Exploit Available | Priority | SLA |
|------|--------|-------------------|----------|-----|
| ≥9.0 | Yes    | Yes               | P0       | Immediate |
| ≥9.0 | Yes    | No                | P1       | 24 hours |
| ≥9.0 | No     | Yes               | P1       | 24 hours |
| ≥7.0 | Yes    | Any               | P1       | 24–72 hours |
| ≥7.0 | No     | Yes               | P2       | 72 hours |
| ≥7.0 | No     | No                | P2       | 30 days |
| <7.0 | Any    | Any               | P3       | 90 days |

## Error Handling
- NVD 429 rate limit: asyncio.sleep(32) and retry via Semaphore
- Claude API error: log and continue; remediation generated on next cycle
- ServiceNow unreachable: return `skipped=True`; no ticket stored

## Known Constraints
- NVD keyword search may return false positives for common product names (e.g., "Apache")
- CVE correlation requires accurate tech stack detection — improve fingerprinting accuracy for better coverage
- Claude remediation generation: ~2–5 seconds per CVE; batch carefully to avoid latency spikes
- CIRCL CVE search is community-maintained and may lag NVD by hours
