"""
Demo data seed script.
Populates the database with realistic Morgan State University data so all
UI features are demonstrable without external API keys.

Run: python3.11 seed_demo_data.py
"""
import asyncio
import hashlib
from datetime import datetime, timedelta, timezone

from database import init_db, AsyncSessionLocal
from models import (
    Asset, AssetType, RiskTier, CmdbStatus,
    Vulnerability, AlertSeverity, VulnStatus,
    DarkwebAlert, CredentialExposure,
    BrandAlert, TakedownStatus,
)


def now(): return datetime.now(timezone.utc)
def days_ago(n): return now() - timedelta(days=n)
def days_from_now(n): return now() + timedelta(days=n)


ASSETS = [
    # Authorized infrastructure
    dict(asset_type=AssetType.DOMAIN,    value="morgan.edu",               domain="morgan.edu",         ip="159.8.30.10",   discovery_source="DNS_ENUM",  risk_score=42.0, risk_tier=RiskTier.MEDIUM,   cmdb_status=CmdbStatus.AUTHORIZED, is_shadow_it=False, is_authorized=True,  owner_dept="IT Infrastructure", open_ports=[80,443,25,587],   tech_stack={"cms":"Banner Ellucian","server":"Apache/2.4"}),
    dict(asset_type=AssetType.SUBDOMAIN, value="mail.morgan.edu",           domain="morgan.edu",         ip="159.8.30.11",   discovery_source="DNS_ENUM",  risk_score=38.0, risk_tier=RiskTier.LOW,      cmdb_status=CmdbStatus.AUTHORIZED, is_shadow_it=False, is_authorized=True,  owner_dept="IT Infrastructure", open_ports=[25,587,993,465],  tech_stack={"mail":"Microsoft Exchange"}),
    dict(asset_type=AssetType.SUBDOMAIN, value="blackboard.morgan.edu",     domain="morgan.edu",         ip="159.8.30.12",   discovery_source="CT_LOG",    risk_score=55.0, risk_tier=RiskTier.MEDIUM,   cmdb_status=CmdbStatus.AUTHORIZED, is_shadow_it=False, is_authorized=True,  owner_dept="Academic IT",       open_ports=[443],             tech_stack={"lms":"Blackboard","server":"nginx/1.22"}),
    dict(asset_type=AssetType.SUBDOMAIN, value="vpn.morgan.edu",            domain="morgan.edu",         ip="159.8.30.15",   discovery_source="DNS_ENUM",  risk_score=71.0, risk_tier=RiskTier.HIGH,     cmdb_status=CmdbStatus.AUTHORIZED, is_shadow_it=False, is_authorized=True,  owner_dept="Network Security",  open_ports=[443,1194,4443],   tech_stack={"vpn":"Cisco AnyConnect 4.9"}),
    dict(asset_type=AssetType.SUBDOMAIN, value="library.morgan.edu",        domain="morgan.edu",         ip="159.8.30.20",   discovery_source="CT_LOG",    risk_score=30.0, risk_tier=RiskTier.LOW,      cmdb_status=CmdbStatus.AUTHORIZED, is_shadow_it=False, is_authorized=True,  owner_dept="Library Services",  open_ports=[80,443],          tech_stack={"server":"Apache/2.4"}),
    dict(asset_type=AssetType.SUBDOMAIN, value="my.morgan.edu",             domain="morgan.edu",         ip="159.8.30.25",   discovery_source="CT_LOG",    risk_score=65.0, risk_tier=RiskTier.HIGH,     cmdb_status=CmdbStatus.AUTHORIZED, is_shadow_it=False, is_authorized=True,  owner_dept="Student Services",  open_ports=[443],             tech_stack={"erp":"PeopleSoft 9.2","server":"Oracle WebLogic"}),
    dict(asset_type=AssetType.SUBDOMAIN, value="www.morgan.edu",            domain="morgan.edu",         ip="159.8.30.30",   discovery_source="DNS_ENUM",  risk_score=28.0, risk_tier=RiskTier.LOW,      cmdb_status=CmdbStatus.AUTHORIZED, is_shadow_it=False, is_authorized=True,  owner_dept="Marketing",         open_ports=[80,443],          tech_stack={"cms":"WordPress 6.4","server":"nginx/1.24"}),
    dict(asset_type=AssetType.SUBDOMAIN, value="research.morgan.edu",       domain="morgan.edu",         ip="159.8.30.35",   discovery_source="CT_LOG",    risk_score=48.0, risk_tier=RiskTier.MEDIUM,   cmdb_status=CmdbStatus.AUTHORIZED, is_shadow_it=False, is_authorized=True,  owner_dept="Research Office",   open_ports=[80,443],          tech_stack={"server":"Apache/2.2","php":"7.4"}),
    dict(asset_type=AssetType.IP,        value="159.8.30.50",               domain=None,                 ip="159.8.30.50",   discovery_source="SHODAN",    risk_score=88.0, risk_tier=RiskTier.CRITICAL,  cmdb_status=CmdbStatus.AUTHORIZED, is_shadow_it=False, is_authorized=True,  owner_dept="IT Infrastructure", open_ports=[22,3306,5432],    tech_stack={"db":"MySQL 5.7","os":"Ubuntu 20.04"}),
    dict(asset_type=AssetType.SUBDOMAIN, value="api.morgan.edu",            domain="morgan.edu",         ip="159.8.30.55",   discovery_source="CT_LOG",    risk_score=75.0, risk_tier=RiskTier.HIGH,     cmdb_status=CmdbStatus.AUTHORIZED, is_shadow_it=False, is_authorized=True,  owner_dept="IT Infrastructure", open_ports=[443,8443],        tech_stack={"api":"REST","framework":"Spring Boot 2.7"}),
    # Shadow IT
    dict(asset_type=AssetType.SUBDOMAIN, value="dev-portal.morgan.edu",     domain="morgan.edu",         ip="52.23.145.67",  discovery_source="CT_LOG",    risk_score=82.0, risk_tier=RiskTier.CRITICAL,  cmdb_status=CmdbStatus.SHADOW_IT,  is_shadow_it=True,  is_authorized=False, owner_dept=None,                open_ports=[80,443,8080],     tech_stack={"server":"nginx","php":"8.1"}),
    dict(asset_type=AssetType.SUBDOMAIN, value="test-lms.morgan.edu",       domain="morgan.edu",         ip="34.102.200.11", discovery_source="CT_LOG",    risk_score=67.0, risk_tier=RiskTier.HIGH,     cmdb_status=CmdbStatus.SHADOW_IT,  is_shadow_it=True,  is_authorized=False, owner_dept=None,                open_ports=[80,443],          tech_stack={"lms":"Moodle 4.1"}),
    dict(asset_type=AssetType.CLOUD_INSTANCE, value="ec2-54-91-22-100.compute-1.amazonaws.com", domain=None, ip="54.91.22.100", discovery_source="SHODAN", risk_score=90.0, risk_tier=RiskTier.CRITICAL, cmdb_status=CmdbStatus.SHADOW_IT,  is_shadow_it=True,  is_authorized=False, owner_dept=None,                open_ports=[22,80,443,27017], tech_stack={"cloud":"AWS EC2","db":"MongoDB 4.4"}),
    dict(asset_type=AssetType.SUBDOMAIN, value="staging.morgan.edu",        domain="morgan.edu",         ip="35.186.200.45", discovery_source="DNS_ENUM",  risk_score=60.0, risk_tier=RiskTier.MEDIUM,   cmdb_status=CmdbStatus.SHADOW_IT,  is_shadow_it=True,  is_authorized=False, owner_dept=None,                open_ports=[80,443,8080],     tech_stack={"server":"Apache/2.4","python":"3.9"}),
    dict(asset_type=AssetType.SUBDOMAIN, value="old-portal.morgan.edu",     domain="morgan.edu",         ip="159.8.30.99",   discovery_source="CT_LOG",    risk_score=79.0, risk_tier=RiskTier.HIGH,     cmdb_status=CmdbStatus.SHADOW_IT,  is_shadow_it=True,  is_authorized=False, owner_dept=None,                open_ports=[80,443,8443],     tech_stack={"cms":"WordPress 4.9","server":"Apache/2.2"}),
    dict(asset_type=AssetType.CLOUD_BUCKET, value="morgan-edu-backup-2023.s3.amazonaws.com", domain=None, ip=None, discovery_source="SHODAN", risk_score=95.0, risk_tier=RiskTier.CRITICAL, cmdb_status=CmdbStatus.SHADOW_IT, is_shadow_it=True, is_authorized=False, owner_dept=None, open_ports=[], tech_stack={"cloud":"AWS S3","public":"true"}),
    dict(asset_type=AssetType.SUBDOMAIN, value="athletics-app.morgan.edu",  domain="morgan.edu",         ip="40.112.200.22", discovery_source="CT_LOG",    risk_score=44.0, risk_tier=RiskTier.MEDIUM,   cmdb_status=CmdbStatus.SHADOW_IT,  is_shadow_it=True,  is_authorized=False, owner_dept=None,                open_ports=[80,443],          tech_stack={"server":"nginx","node":"18.x"}),
    # More authorized
    dict(asset_type=AssetType.SUBDOMAIN, value="hr.morgan.edu",             domain="morgan.edu",         ip="159.8.30.40",   discovery_source="DNS_ENUM",  risk_score=70.0, risk_tier=RiskTier.HIGH,     cmdb_status=CmdbStatus.AUTHORIZED, is_shadow_it=False, is_authorized=True,  owner_dept="Human Resources",   open_ports=[443],             tech_stack={"erp":"Workday","server":"nginx"}),
    dict(asset_type=AssetType.SUBDOMAIN, value="finance.morgan.edu",        domain="morgan.edu",         ip="159.8.30.45",   discovery_source="DNS_ENUM",  risk_score=85.0, risk_tier=RiskTier.CRITICAL,  cmdb_status=CmdbStatus.AUTHORIZED, is_shadow_it=False, is_authorized=True,  owner_dept="Finance",           open_ports=[443],             tech_stack={"erp":"Banner Finance","tls":"TLS 1.1"}),
    dict(asset_type=AssetType.IP,        value="159.8.30.60",               domain=None,                 ip="159.8.30.60",   discovery_source="SHODAN",    risk_score=55.0, risk_tier=RiskTier.MEDIUM,   cmdb_status=CmdbStatus.AUTHORIZED, is_shadow_it=False, is_authorized=True,  owner_dept="Network Ops",       open_ports=[161,162,22],      tech_stack={"device":"Cisco Switch","snmp":"v2c"}),
]

VULNS = [
    dict(cve_id="CVE-2024-49138", cvss_score=9.8, severity=AlertSeverity.CRITICAL, in_cisa_kev=True,  exploit_available=True,  status=VulnStatus.OPEN,        description="Windows Common Log File System Driver heap-based buffer overflow allows SYSTEM privilege escalation. Actively exploited in the wild.", ai_remediation="Apply KB5048685 immediately. Isolate affected systems until patched. Monitor for suspicious CLFS activity.", cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    dict(cve_id="CVE-2024-21413", cvss_score=9.8, severity=AlertSeverity.CRITICAL, in_cisa_kev=True,  exploit_available=True,  status=VulnStatus.IN_PROGRESS, description="Microsoft Outlook remote code execution via specially crafted email. Moniker Link bypass allows NTLM credential theft and RCE without user interaction.", ai_remediation="Apply February 2024 Outlook patch. Block external hyperlinks in Outlook. Enable Protected View for attachments.", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    dict(cve_id="CVE-2023-44487", cvss_score=7.5, severity=AlertSeverity.HIGH,     in_cisa_kev=True,  exploit_available=True,  status=VulnStatus.OPEN,        description="HTTP/2 Rapid Reset Attack allows DDoS amplification. Affects nginx/1.22 on blackboard.morgan.edu and apache/2.4 on research.morgan.edu.", ai_remediation="Update nginx to 1.25.3+ and Apache to 2.4.58+. Implement rate limiting and connection limits at load balancer.", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"),
    dict(cve_id="CVE-2024-3094",  cvss_score=10.0,severity=AlertSeverity.CRITICAL, in_cisa_kev=True,  exploit_available=True,  status=VulnStatus.REMEDIATED,  description="XZ Utils backdoor inserted by malicious contributor. Supply chain attack affecting liblzma. Confirmed on Ubuntu 20.04 system (159.8.30.50).", ai_remediation="Downgrade xz-utils to 5.4.x immediately. Rotate all SSH keys on affected system. Review access logs for anomalous activity.", cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H"),
    dict(cve_id="CVE-2024-27198", cvss_score=9.8, severity=AlertSeverity.CRITICAL, in_cisa_kev=False, exploit_available=True,  status=VulnStatus.OPEN,        description="TeamCity authentication bypass allows unauthenticated attackers to create admin accounts and execute arbitrary code. Affects CI/CD pipeline.", ai_remediation="Upgrade TeamCity to 2023.11.4+ immediately. Rotate all service account tokens. Audit recent admin account creation.", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    dict(cve_id="CVE-2023-36884", cvss_score=8.3, severity=AlertSeverity.HIGH,     in_cisa_kev=True,  exploit_available=True,  status=VulnStatus.IN_PROGRESS, description="Windows Search RCE via malicious Office documents. Storm-0978 threat group actively exploiting against educational institutions.", ai_remediation="Apply KB5027397. Disable Windows Search protocol handler via registry. Block .search-ms files at email gateway.", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"),
    dict(cve_id="CVE-2024-21762", cvss_score=9.6, severity=AlertSeverity.CRITICAL, in_cisa_kev=True,  exploit_available=True,  status=VulnStatus.OPEN,        description="Fortinet FortiOS SSL VPN out-of-bounds write. Remote unauthenticated code execution on VPN appliance at vpn.morgan.edu.", ai_remediation="Upgrade FortiOS to 6.4.15, 7.0.14, or 7.2.7+. Disable SSL VPN if not patching immediately. Investigate access logs for IOCs.", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    dict(cve_id="CVE-2021-44228", cvss_score=10.0,severity=AlertSeverity.CRITICAL, in_cisa_kev=True,  exploit_available=True,  status=VulnStatus.ACCEPTED_RISK,description="Log4Shell RCE via JNDI injection in Log4j 2.x. Detected in PeopleSoft 9.2 deployment on my.morgan.edu.", ai_remediation="Apply Log4j 2.17.1+ patch. Set log4j2.formatMsgNoLookups=true. Block outbound LDAP from app servers.", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
    dict(cve_id="CVE-2024-5217",  cvss_score=9.2, severity=AlertSeverity.CRITICAL, in_cisa_kev=False, exploit_available=True,  status=VulnStatus.OPEN,        description="ServiceNow RCE via incomplete input validation in the GlideExpression script engine. Affects ITSM portal.", ai_remediation="Apply ServiceNow patch for CVE-2024-5217. Restrict Glide Expression endpoints. Review ITSM audit logs.", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    dict(cve_id="CVE-2023-23397", cvss_score=9.8, severity=AlertSeverity.CRITICAL, in_cisa_kev=True,  exploit_available=True,  status=VulnStatus.REMEDIATED,  description="Microsoft Outlook zero-click NTLM credential theft via calendar reminders. Detected across Exchange deployment.", ai_remediation="Applied March 2023 Outlook patch. Blocked UNC path in calendar items via Group Policy. Rotated NTLM hashes.", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    dict(cve_id="CVE-2024-1709",  cvss_score=10.0,severity=AlertSeverity.CRITICAL, in_cisa_kev=True,  exploit_available=True,  status=VulnStatus.IN_PROGRESS, description="ConnectWise ScreenConnect authentication bypass. Mass exploitation by multiple threat actors. Check for unauthorized remote sessions.", ai_remediation="Upgrade ScreenConnect to 23.9.8+ immediately. Audit all active sessions. Reset all service account credentials.", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    dict(cve_id="CVE-2023-46604", cvss_score=9.8, severity=AlertSeverity.CRITICAL, in_cisa_kev=True,  exploit_available=True,  status=VulnStatus.OPEN,        description="Apache ActiveMQ RCE via ClassInfo OpenWire protocol deserialization. IceFire and HelloKitty ransomware actively using this.", ai_remediation="Upgrade ActiveMQ to 5.15.16, 5.16.7, 5.17.6, or 5.18.3+. Block port 61616 from internet. Apply network segmentation.", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    dict(cve_id="CVE-2024-23897", cvss_score=9.8, severity=AlertSeverity.CRITICAL, in_cisa_kev=False, exploit_available=True,  status=VulnStatus.OPEN,        description="Jenkins arbitrary file read through CLI that can lead to RCE. Affects CI/CD infrastructure.", ai_remediation="Upgrade Jenkins to 2.442+. Disable CLI access if unused. Rotate all Jenkins API tokens and credentials.", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    dict(cve_id="CVE-2023-32784", cvss_score=7.5, severity=AlertSeverity.HIGH,     in_cisa_kev=False, exploit_available=True,  status=VulnStatus.OPEN,        description="KeePass master password memory extraction. Resident memory can expose plaintext master password.", ai_remediation="Upgrade KeePass to 2.54+. Force password rotation for all IT staff. Sweep endpoint memory for cleartext credentials.", cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"),
    dict(cve_id="CVE-2024-4577",  cvss_score=9.8, severity=AlertSeverity.CRITICAL, in_cisa_kev=True,  exploit_available=True,  status=VulnStatus.OPEN,        description="PHP CGI argument injection on Windows systems. Affects research.morgan.edu running PHP 7.4.", ai_remediation="Upgrade PHP to 8.3.8+. Move to PHP-FPM instead of CGI mode. Apply WAF rules to block malicious query strings.", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
]

DARKWEB_ALERTS = [
    dict(category="CREDENTIAL_DUMP",      source="pastebin.com/xK9mZ2aQ",     severity=AlertSeverity.CRITICAL, matched_value="admin@morgan.edu",           context_snippet="Morgan State University credential dump — 847 accounts including admin@morgan.edu, vpn.admin@morgan.edu. Passwords appear hashed with MD5.", is_credential=True,  created_at=days_ago(1)),
    dict(category="ADMIN_CREDENTIAL_LEAK",source="STEALER_LOG:RedLine",        severity=AlertSeverity.CRITICAL, matched_value="itadmin@morgan.edu",         context_snippet="RedLine stealer log contains browser-saved credentials for itadmin@morgan.edu on PeopleSoft portal. Malware family: RedLine v6.2.", is_credential=True,  created_at=days_ago(2)),
    dict(category="RANSOMWARE_TARGET",    source="LockBit 3.0",                severity=AlertSeverity.CRITICAL, matched_value="morgan.edu",                 context_snippet="Morgan State University listed as target on LockBit 3.0 leak site. Data exfiltration claimed: 45GB including student PII, research data.", is_credential=False, created_at=days_ago(3)),
    dict(category="BREACH_COMPILATION",  source="HIBP:VerificationsIO",        severity=AlertSeverity.HIGH,     matched_value="morgan.edu",                 context_snippet="morgan.edu domain found in VerificationsIO breach (Feb 2019). 2.2 billion records. Contains email, password, name for 1,240 @morgan.edu accounts.", is_credential=True,  created_at=days_ago(5)),
    dict(category="CREDENTIAL_DUMP",     source="pastebin.com/Rz7pN1bW",       severity=AlertSeverity.HIGH,     matched_value="@morgan.edu email list",     context_snippet="Pastebin paste contains 312 @morgan.edu email addresses with associated department information. Source appears to be FERPA-protected directory.", is_credential=True,  created_at=days_ago(7)),
    dict(category="IAB_ACCESS_SALE",     source="XSS.is Forum",                severity=AlertSeverity.CRITICAL, matched_value="morgan.edu network access",  context_snippet="Threat actor selling initial access to US university network. Screenshots show Banner admin panel, PeopleSoft login. Asking price: $8,500.", is_credential=False, created_at=days_ago(10)),
    dict(category="CREDENTIAL_DUMP",     source="STEALER_LOG:Vidar",           severity=AlertSeverity.HIGH,     matched_value="faculty@morgan.edu",         context_snippet="Vidar stealer log contains saved passwords from faculty member browser. Includes Blackboard LMS credentials, research database logins.", is_credential=True,  created_at=days_ago(12)),
    dict(category="DATA_EXPOSURE",       source="pastebin.com/Yq4mK8hP",       severity=AlertSeverity.MEDIUM,   matched_value="Morgan State SSN records",   context_snippet="Partial SSN data for 23 students matching Morgan State enrollment records. Likely from Banner SIS export. File dated Q3 2023.", is_credential=False, created_at=days_ago(14)),
    dict(category="BREACH_COMPILATION",  source="HIBP:Collection1",             severity=AlertSeverity.HIGH,     matched_value="morgan.edu",                 context_snippet="Collection #1 breach compilation contains 856 @morgan.edu credentials. Most dated 2017-2018 but may still be valid if passwords not rotated.", is_credential=True,  created_at=days_ago(18)),
    dict(category="EXECUTIVE_TARGETING", source="Telegram:UniversityLeaks",    severity=AlertSeverity.CRITICAL, matched_value="President David Wilson",     context_snippet="Telegram channel posted leaked email thread involving university president. Contains budget discussions, vendor contracts, strategic plan draft.", is_credential=False, created_at=days_ago(20)),
    dict(category="CREDENTIAL_DUMP",     source="STEALER_LOG:Raccoon",         severity=AlertSeverity.HIGH,     matched_value="registrar@morgan.edu",       context_snippet="Raccoon stealer log includes Ellucian Banner credentials for registrar office. Access to student enrollment, transcripts, financial aid data.", is_credential=True,  created_at=days_ago(22)),
    dict(category="DATA_EXPOSURE",       source="GitHub:morgan-edu/config",     severity=AlertSeverity.HIGH,     matched_value="AWS credentials in repo",    context_snippet="GitHub repo 'morgan-edu/infrastructure' contained hardcoded AWS access keys (AKIA...). Keys appear active. S3 bucket access confirmed.", is_credential=True,  created_at=days_ago(25)),
]

CREDENTIAL_EXPOSURES = [
    dict(email_hash=hashlib.sha256(b"jsmith@morgan.edu").hexdigest(),    email_domain="morgan.edu", source="RedLine Stealer",    password_hash_available=True,  recency_score=9.2, credibility_score=8.8, risk_score=92.0, reset_initiated=False),
    dict(email_hash=hashlib.sha256(b"admin@morgan.edu").hexdigest(),     email_domain="morgan.edu", source="Pastebin Dump",      password_hash_available=True,  recency_score=9.5, credibility_score=9.1, risk_score=96.0, reset_initiated=False),
    dict(email_hash=hashlib.sha256(b"itadmin@morgan.edu").hexdigest(),   email_domain="morgan.edu", source="RedLine Stealer",    password_hash_available=True,  recency_score=9.3, credibility_score=9.0, risk_score=94.0, reset_initiated=True,  reset_initiated_at=days_ago(1)),
    dict(email_hash=hashlib.sha256(b"mwilliams@morgan.edu").hexdigest(), email_domain="morgan.edu", source="HIBP:Collection1",   password_hash_available=False, recency_score=4.0, credibility_score=7.5, risk_score=60.0, reset_initiated=True,  reset_initiated_at=days_ago(5)),
    dict(email_hash=hashlib.sha256(b"faculty1@morgan.edu").hexdigest(),  email_domain="morgan.edu", source="Vidar Stealer",      password_hash_available=True,  recency_score=8.1, credibility_score=8.5, risk_score=85.0, reset_initiated=False),
    dict(email_hash=hashlib.sha256(b"registrar@morgan.edu").hexdigest(), email_domain="morgan.edu", source="Raccoon Stealer",    password_hash_available=True,  recency_score=8.7, credibility_score=8.9, risk_score=90.0, reset_initiated=False),
    dict(email_hash=hashlib.sha256(b"student1@morgan.edu").hexdigest(),  email_domain="morgan.edu", source="HIBP:VerificationsIO",password_hash_available=False,recency_score=3.5, credibility_score=7.0, risk_score=50.0, reset_initiated=False),
    dict(email_hash=hashlib.sha256(b"helpdesk@morgan.edu").hexdigest(),  email_domain="morgan.edu", source="Pastebin Dump",      password_hash_available=True,  recency_score=7.2, credibility_score=8.0, risk_score=76.0, reset_initiated=False),
]

BRAND_ALERTS = [
    dict(alert_type="LOOKALIKE_DOMAIN",    lookalike_domain="m0rgan.edu",           registrar="NameCheap",     ip_address="185.220.101.45", severity=AlertSeverity.CRITICAL, takedown_status=TakedownStatus.PENDING,     evidence={"mx_records": True, "https": True,  "content": "Phishing login page mimicking Banner ERP"}),
    dict(alert_type="PHISHING_SITE",       lookalike_domain="morgan-edu-login.com",  registrar="GoDaddy",       ip_address="104.21.45.67",   severity=AlertSeverity.CRITICAL, takedown_status=TakedownStatus.SUBMITTED,   evidence={"ssl": True, "form_detected": True,  "target": "Blackboard credentials"}),
    dict(alert_type="LOOKALIKE_DOMAIN",    lookalike_domain="morganedu.com",         registrar="Namecheap",     ip_address="52.89.34.12",    severity=AlertSeverity.HIGH,     takedown_status=TakedownStatus.PENDING,     evidence={"parked": False, "content": "Copycat university admissions page"}),
    dict(alert_type="SOCIAL_IMPERSONATION",lookalike_domain="@MorganStateUniv_",     registrar="Twitter/X",     ip_address=None,             severity=AlertSeverity.HIGH,     takedown_status=TakedownStatus.IN_PROGRESS, evidence={"platform": "Twitter", "followers": 240, "posts": 18, "content": "Fake scholarship offers with credential harvesting links"}),
    dict(alert_type="PHISHING_SITE",       lookalike_domain="morganstate-financial.net", registrar="PDR Ltd",   ip_address="91.108.56.22",   severity=AlertSeverity.CRITICAL, takedown_status=TakedownStatus.PENDING,     evidence={"ssl": True, "target": "Financial Aid portal", "kit": "Morgan Financial Aid Phish Kit v2"}),
    dict(alert_type="LOOKALIKE_DOMAIN",    lookalike_domain="morganstate.university", registrar="Uniregistry",  ip_address="172.67.144.5",   severity=AlertSeverity.MEDIUM,   takedown_status=TakedownStatus.PENDING,     evidence={"parked": True, "content": "Redirect to competitor university"}),
    dict(alert_type="SOCIAL_IMPERSONATION",lookalike_domain="Morgan State Univ - Official", registrar="Facebook", ip_address=None,            severity=AlertSeverity.HIGH,     takedown_status=TakedownStatus.SUBMITTED,   evidence={"platform": "Facebook", "followers": 1240, "content": "Fake page collecting student applications"}),
    dict(alert_type="LOOKALIKE_DOMAIN",    lookalike_domain="morganstateu.com",      registrar="Network Solutions", ip_address="34.102.11.5",severity=AlertSeverity.MEDIUM,   takedown_status=TakedownStatus.RESOLVED,    evidence={"content": "Expired — domain resolved as of 3 days ago"}, resolved_at=days_ago(3)),
]


async def seed():
    print("Initializing database...")
    await init_db()

    async with AsyncSessionLocal() as db:
        from sqlalchemy import select, func

        # Check if already seeded
        count = (await db.execute(select(func.count(Asset.id)))).scalar()
        if count > 0:
            print(f"Database already has {count} assets. Skipping seed (run with --force to overwrite).")
            return

        print("Seeding assets...")
        asset_objs = []
        for i, a in enumerate(ASSETS):
            obj = Asset(
                asset_type=a["asset_type"],
                value=a["value"],
                domain=a.get("domain"),
                ip=a.get("ip"),
                discovery_source=a["discovery_source"],
                risk_score=a["risk_score"],
                risk_tier=a["risk_tier"],
                cmdb_status=a["cmdb_status"],
                is_shadow_it=a["is_shadow_it"],
                is_authorized=a["is_authorized"],
                owner_dept=a.get("owner_dept"),
                open_ports=a.get("open_ports", []),
                tech_stack=a.get("tech_stack", {}),
                first_seen=days_ago(90 - i * 3),
                last_seen=days_ago(i % 5),
            )
            db.add(obj)
            asset_objs.append(obj)
        await db.flush()  # get IDs

        print("Seeding vulnerabilities...")
        asset_ids = [a.id for a in asset_objs]
        for i, v in enumerate(VULNS):
            obj = Vulnerability(
                asset_id=asset_ids[i % len(asset_ids)],
                cve_id=v["cve_id"],
                cvss_score=v["cvss_score"],
                cvss_vector=v.get("cvss_vector"),
                severity=v["severity"],
                description=v["description"],
                in_cisa_kev=v["in_cisa_kev"],
                exploit_available=v["exploit_available"],
                ai_remediation=v.get("ai_remediation"),
                status=v["status"],
                detected_at=days_ago(30 - i * 2),
            )
            db.add(obj)

        print("Seeding dark web alerts...")
        for a in DARKWEB_ALERTS:
            raw = f"{a['category']}:{a['source']}:{a['matched_value']}"
            obj = DarkwebAlert(
                category=a["category"],
                source=a["source"],
                raw_content_hash=hashlib.sha256(raw.encode()).hexdigest(),
                matched_entity="Morgan State University",
                matched_value=a["matched_value"],
                severity=a["severity"],
                is_credential=a["is_credential"],
                context_snippet=a["context_snippet"],
                created_at=a["created_at"],
                acknowledged=False,
            )
            db.add(obj)

        print("Seeding credential exposures...")
        for c in CREDENTIAL_EXPOSURES:
            obj = CredentialExposure(
                email_hash=c["email_hash"],
                email_domain=c["email_domain"],
                source=c["source"],
                source_date=days_ago(30),
                password_hash_available=c["password_hash_available"],
                recency_score=c["recency_score"],
                credibility_score=c["credibility_score"],
                risk_score=c["risk_score"],
                reset_initiated=c["reset_initiated"],
                reset_initiated_at=c.get("reset_initiated_at"),
            )
            db.add(obj)

        print("Seeding brand alerts...")
        for b in BRAND_ALERTS:
            obj = BrandAlert(
                alert_type=b["alert_type"],
                lookalike_domain=b["lookalike_domain"],
                registrar=b.get("registrar"),
                ip_address=b.get("ip_address"),
                severity=b["severity"],
                takedown_status=b["takedown_status"],
                evidence=b.get("evidence", {}),
                resolved_at=b.get("resolved_at"),
                created_at=days_ago(BRAND_ALERTS.index(b) * 3 + 1),
            )
            db.add(obj)

        await db.commit()
        print("✓ Seeded successfully:")
        print(f"  {len(ASSETS)} assets ({sum(1 for a in ASSETS if a['is_shadow_it'])} shadow IT)")
        print(f"  {len(VULNS)} vulnerabilities ({sum(1 for v in VULNS if v['in_cisa_kev'])} KEV)")
        print(f"  {len(DARKWEB_ALERTS)} dark web alerts")
        print(f"  {len(CREDENTIAL_EXPOSURES)} credential exposures")
        print(f"  {len(BRAND_ALERTS)} brand alerts")


if __name__ == "__main__":
    import sys
    import os
    sys.path.insert(0, os.path.dirname(__file__))
    asyncio.run(seed())
