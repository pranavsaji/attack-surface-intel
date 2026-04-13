# Workflow: Real-Time Incident Escalation

## Objective
Ensure Critical security findings are escalated through all notification channels within **15 minutes** of detection.

## Trigger
`services/alert_service.py::dispatch_alert` is called with `severity="CRITICAL"` from any agent or tool.

## Critical Alert Categories (Auto-Escalate)

| Category | Source | Example |
|----------|--------|---------|
| `ADMIN_CREDENTIAL_LEAK` | Dark web | VPN admin creds in stealer log |
| `RANSOMWARE_TARGET` | ransomware.live | University named as victim/target |
| `IAB_ACCESS_SALE` | Dark web forums | "Selling access to morgan.edu" |
| `SENSITIVE_DATA_SALE` | Dark web | FERPA data, research IP for sale |
| `EXECUTIVE_TARGETING` | Dark web | Named faculty/executive in attack plan |
| `asset_critical` | EASM | Asset with risk score ≥85 discovered |
| `vuln_critical` | Vuln agent | CVSS ≥9.0 or active KEV on live asset |
| `brand_critical` | Brand agent | Active phishing site confirmed |
| `cert_expiry` | Cert analyzer | Certificate expiring ≤7 days |

## Escalation Sequence (< 15 minutes total)

### T+0: Detection
- Agent or tool detects Critical finding
- Calls `dispatch_alert(event_type, data, severity="CRITICAL")`

### T+0 to T+1: SSE Broadcast
- `main.py::broadcast_event` pushes event to all connected dashboard clients
- Analysts monitoring the dashboard see real-time alert in `AlertFeed` component
- No human action required — automatic

### T+1 to T+5: Email Dispatch
- `tools/reporting/email_sender.py::send_alert_email`
- Subject: `[CRITICAL] EASM Alert: {event_type}`
- Recipients: `ALERT_EMAIL_RECIPIENTS` env var (CISO, security team)
- Body: event type, matched entity, context, dashboard link

### T+5 to T+10: SIEM Export (if configured)
- `tools/reporting/siem_exporter.py::export_alert`
- Pushes CEF/JSON event to configured SIEM endpoint
- Enables correlation with other security tools (Splunk, Microsoft Sentinel)

### T+10 to T+15: Manual Confirmation
- On-call analyst receives email and SSE notification
- Opens platform dashboard → Reviews alert detail
- Acknowledges via `PATCH /darkweb/alerts/{id}/acknowledge`

## Post-Escalation Response Playbooks

### Ransomware Targeting
1. Immediately notify University CISO and CIO
2. Activate incident response plan if active compromise suspected
3. Review all external-facing assets for indicators of compromise
4. Check VPN and remote access logs for unauthorized access
5. Coordinate with CISA and MS-ISAC if University receives ransomware demand

### Admin Credential Leak
1. Immediately force password reset for affected account
   - `POST /darkweb/credentials/{id}/reset`
   - Notify affected user's department IT
2. Audit recent login activity for affected account in Active Directory
3. Check for lateral movement from compromised credential
4. Review whether credential was used in any external services (SSO audit)

### Phishing Site Active
1. Initiate takedown: `POST /brand/takedown/{alert_id}`
2. Email abuse report to registrar (generated automatically by takedown workflow)
3. Notify University communications team for student/faculty awareness
4. Add phishing domain to DNS blocklist and email filtering rules

### Critical Asset Discovered (Shadow IT)
1. Attempt to identify owner via DNS/WHOIS and department outreach
2. If critical risk: request immediate firewall block until ownership confirmed
3. Create ServiceNow ticket for urgent remediation
4. Re-scan in 24 hours to verify remediation

## Notification Suppression
- Duplicate alerts (same `raw_content_hash`) are suppressed — dedup in `darkweb_agent._record_alert`
- High-volume scans can generate many MEDIUM/LOW alerts — only CRITICAL/HIGH trigger email
- Snooze a specific alert type: update `AlertConfig` via `PUT /settings/alerts`

## SLA Tracking
All Critical alerts must be acknowledged within 4 business hours.
Track acknowledgment via `darkweb_alerts.acknowledged` and `acknowledged_by` fields.
Unacknowledged Critical alerts included in weekly digest with flag.
