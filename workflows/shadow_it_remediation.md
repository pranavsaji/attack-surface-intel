# Workflow: 90-Day Shadow IT Remediation

## Objective
Identify and remediate ≥95% of Shadow IT assets (internet-facing assets deployed outside formal IT governance) within 90 days of contract start. This is a contractual success criterion for solicitation 26/PRO-0022-S.

## Definition
**Shadow IT** = Any internet-facing asset attributable to Morgan State University that:
- Is not registered in the University's Configuration Management Database (CMDB)
- Has no assigned owner/department
- Was deployed without formal IT security review

## Success Criterion
≥95% of identified Shadow IT assets remediated within 90 days.
Tracked via: `services/shadow_it_service.py::get_shadow_it_summary()`
Reported in: `Report.shadow_it_remediation_rate`

---

## Phase 1: Discovery (Days 1–30)

### Actions
1. Run full EASM scan (`POST /scan/trigger` with `scan_type=FULL`)
2. Cross-reference all discovered assets against provided authorized CMDB inventory
   - If University provides CMDB export: load into `assets` table with `cmdb_status=AUTHORIZED`
   - If no CMDB provided: all discovered assets start as `cmdb_status=UNKNOWN`
3. Assets with no owner_dept after cross-reference → flag as `is_shadow_it=True`, `cmdb_status=SHADOW_IT`
4. Run `services/shadow_it_service.py::get_shadow_it_summary()` to baseline counts

### Deliverable
**Shadow IT Identification Report** — includes:
- Total assets discovered
- Assets confirmed authorized
- Assets identified as Shadow IT (by type, risk tier, department attribution if determinable)
- Risk scores for all Shadow IT assets

### CMDB Onboarding (Required from University)
To complete CMDB cross-reference, request from University IT:
- Export of all authorized internet-facing assets (IP, domain, cloud resources)
- Department/owner attribution for known assets
- Format: CSV or JSON with fields: asset_value, asset_type, owner_dept, authorized=true

---

## Phase 2: Triage & Notification (Days 31–60)

### Priority Order
1. **CRITICAL risk Shadow IT** (score ≥85) — immediate remediation required
2. **HIGH risk Shadow IT** (score ≥65) — 72-hour remediation window
3. **MEDIUM risk Shadow IT** (score ≥40) — 30-day remediation window
4. **LOW risk Shadow IT** (score <40) — 90-day remediation window

### Remediation Options
For each Shadow IT asset, University IT team should select one of:
- **Authorize** — Asset is legitimate; assign owner, add to CMDB (`PATCH /assets/{id}` with `cmdb_status=AUTHORIZED`)
- **Decommission** — Asset is no longer needed; take offline (`cmdb_status=DECOMMISSIONED`)
- **Migrate** — Asset to be moved to official infrastructure

### Analyst Support
- Security analyst provides asset attribution investigation (WHOIS, department outreach)
- Weekly progress reports sent to CISO via `GET /reports` (WEEKLY type)
- ServiceNow tickets created for High/Critical Shadow IT via `POST /vulns/{id}/ticket`

---

## Phase 3: Verification (Days 61–90)

### Actions
1. Re-scan all previously identified Shadow IT assets
2. Verify remediation: authorized assets have `cmdb_status=AUTHORIZED` and `owner_dept` set
3. Verify decommissioned assets no longer resolve (DNS check + TCP connect test)
4. Calculate remediation rate: `shadow_it_remediated / shadow_it_total × 100`

### Deliverable
**Shadow IT Remediation Report** (generated via `POST /reports/generate` with `report_type=SHADOW_IT`)
- Total Shadow IT identified
- Remediation rate (must be ≥95% to meet contract SLA)
- Breakdown by type and risk tier
- Evidence: scan results, CMDB updates, decommission confirmations
- Remaining items and remediation plan for any below 95%

---

## Tracking Queries

```
# Current remediation rate
GET /assets/summary → shadow_it_rate

# All pending Shadow IT assets
GET /assets?is_shadow_it=true&cmdb_status=SHADOW_IT

# Critical Shadow IT
GET /assets?is_shadow_it=true&risk_tier=CRITICAL

# Authorize an asset
PATCH /assets/{id}  {"cmdb_status": "AUTHORIZED", "owner_dept": "IT Operations"}
```

## Escalation
If remediation rate < 80% at Day 60:
- Escalate to University CISO and CIO
- Request emergency IT governance review
- Accelerate decommission decisions for high-risk unattributed assets
