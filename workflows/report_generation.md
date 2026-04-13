# Workflow: Automated Report Generation

## Objective
Generate and deliver structured security reports — weekly analyst digests, monthly executive briefs, and 90-day Shadow IT remediation reports — with AI-drafted narrative via Claude.

## Triggers
- **Weekly digest:** Every Monday at 07:00 UTC (`report_agent.weekly_digest`)
- **Monthly brief:** 1st of month at 07:00 UTC (`report_agent.monthly_brief`)
- **On-demand:** `POST /reports/generate` with `report_type` and `period_days`

## Report Types

| Type | Audience | Cadence | Claude Prompt Style |
|------|----------|---------|---------------------|
| WEEKLY | Security team | Monday 07:00 | Analyst — technical, CVE IDs, specific remediation |
| MONTHLY | CISO, President, Board | 1st of month | Executive — business risk, non-technical |
| SHADOW_IT | CISO, University IT | On-demand | Technical — asset counts, remediation rate, evidence |
| ON_DEMAND | Any role | Manual trigger | Analyst style with custom period |

## Execution Sequence

### Step 1 — Data Collection
**Agent:** `agents/report_agent.py::_collect_period_data`

Collects for the report period:
- Asset counts by risk tier (Critical/High/Medium/Low)
- Shadow IT total, remediated count, remediation rate
- Dark web alerts: total and critical count
- Credential exposures
- Brand/fraud alerts
- Top 10 vulnerabilities by CVSS (for High/Critical)

### Step 2 — Claude Narrative Generation
**Agent:** `agents/report_agent.py::_generate_report`
**Model:** Claude claude-sonnet-4-6

**Weekly/Analyst system prompt:**
> Technical digest for security operations team. Include CVE IDs, CVSS scores, affected systems, remediation steps. Structure: Threat Summary | New Critical/High Assets | Vulnerability Highlights | Dark Web Activity | Brand Threats | Action Items.

**Monthly/Executive system prompt:**
> Executive briefing for university president and board. Non-technical language. Lead with risk and business impact. Structure: Executive Summary (3 bullets) | Key Risks This Period | Positive Actions Taken | Recommended Decisions Needed.

**Input:** Formatted metrics string with all KPIs
**Output:** 500–1500 word narrative

### Step 3 — PDF Rendering
**Tool:** `tools/reporting/pdf_generator.py::generate_pdf`
- Build styled HTML with KPI grid, narrative section, vulnerability table
- Render to PDF via WeasyPrint
- **Fallback:** If WeasyPrint fails, save as HTML with `.html` extension
- File saved to `REPORTS_DIR` (default: `/app/reports`)
- Format: `{type}_{YYYYMMDD_HHMMSS}.pdf`

### Step 4 — Database Persistence
- Record in `reports` table with: type, title, period, pdf_path, shadow_it_remediation_rate
- Accessible via `GET /reports` and `GET /reports/{id}/download`

### Step 5 — Email Delivery
**Tool:** `tools/reporting/email_sender.py::send_report_email`
- To: `ALERT_EMAIL_RECIPIENTS`
- Subject: Report title
- Body: First 2000 characters of narrative + "[Full PDF attached]"
- Attachment: PDF file

## Expected Outputs
- PDF file on disk at `REPORTS_DIR/{type}_{timestamp}.pdf`
- Record in `reports` table
- Email sent to all configured recipients

## Shadow IT Remediation Report
Special report for 90-day contractual deliverable.
Generated via: `POST /reports/generate {"report_type": "SHADOW_IT", "period_days": 90}`

Includes:
- Total Shadow IT assets identified
- Remediation rate (must be ≥95% to meet SLA)
- Evidence per asset: before/after scan results, CMDB updates
- Any remaining items with owner and due date

## Error Handling
- Claude API timeout: retry once; if still fails, generate report without narrative (metrics only)
- WeasyPrint CSS warning: safe to ignore; output PDF is still valid
- Email delivery failure: log error; report still saved to disk and database
- File system full: log CRITICAL alert; report generation fails

## Report Archive
- Reports stored indefinitely in `REPORTS_DIR`
- Old reports accessible at `GET /reports/{id}/download`
- No automatic deletion — archive management is University IT responsibility
