"""
PDF report generator using WeasyPrint.
Builds styled HTML from report data and narrative, then renders to PDF.
"""
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Dict

logger = logging.getLogger(__name__)


async def generate_pdf(
    title: str,
    narrative: str,
    data: Dict,
    report_type: str,
) -> str:
    """
    Render an HTML report to PDF and save to the reports directory.
    Returns the PDF file path.
    """
    from config import settings
    reports_dir = Path(settings.reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{report_type.lower()}_{timestamp}.pdf"
    pdf_path = str(reports_dir / filename)

    html = _build_html(title, narrative, data, report_type)

    try:
        from weasyprint import HTML as WeasyHTML
        WeasyHTML(string=html).write_pdf(pdf_path)
        logger.info("PDF report generated: %s", pdf_path)
    except Exception as e:
        logger.error("WeasyPrint PDF generation failed: %s — saving HTML fallback", e)
        html_path = pdf_path.replace(".pdf", ".html")
        with open(html_path, "w") as f:
            f.write(html)
        return html_path

    return pdf_path


def _build_html(title: str, narrative: str, data: Dict, report_type: str) -> str:
    asset_counts = data.get("asset_counts", {})
    top_vulns = data.get("top_vulns", [])

    vuln_rows = "".join(
        f"<tr><td>{v['cve_id']}</td><td>{v['cvss']}</td>"
        f"<td>{'Yes' if v['in_kev'] else 'No'}</td><td>{v['status']}</td></tr>"
        for v in top_vulns
    )

    return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<style>
  body {{ font-family: Arial, sans-serif; margin: 40px; color: #222; }}
  h1 {{ color: #1a237e; border-bottom: 3px solid #1a237e; padding-bottom: 8px; }}
  h2 {{ color: #283593; margin-top: 30px; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin: 20px 0; }}
  .kpi {{ background: #e8eaf6; border-radius: 8px; padding: 16px; text-align: center; }}
  .kpi-value {{ font-size: 2em; font-weight: bold; color: #1a237e; }}
  .kpi-label {{ font-size: 0.85em; color: #555; }}
  .critical {{ color: #c62828; font-weight: bold; }}
  .high {{ color: #e65100; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 12px; }}
  th {{ background: #1a237e; color: white; padding: 8px; text-align: left; }}
  td {{ padding: 8px; border-bottom: 1px solid #ddd; }}
  tr:nth-child(even) {{ background: #f5f5f5; }}
  .narrative {{ white-space: pre-wrap; line-height: 1.6; margin-top: 20px; }}
  .footer {{ margin-top: 40px; font-size: 0.8em; color: #888; border-top: 1px solid #ddd; padding-top: 12px; }}
</style>
</head>
<body>
<h1>{title}</h1>
<p>Generated: {datetime.now().strftime('%B %d, %Y at %H:%M UTC')} | Period: {data.get('period_start','')[:10]} – {data.get('period_end','')[:10]}</p>

<h2>Executive Metrics</h2>
<div class="kpi-grid">
  <div class="kpi"><div class="kpi-value critical">{asset_counts.get('CRITICAL',0)}</div><div class="kpi-label">Critical Assets</div></div>
  <div class="kpi"><div class="kpi-value">{asset_counts.get('HIGH',0)}</div><div class="kpi-label">High Risk Assets</div></div>
  <div class="kpi"><div class="kpi-value">{data.get('total_assets',0)}</div><div class="kpi-label">Total Assets</div></div>
  <div class="kpi"><div class="kpi-value">{data.get('shadow_it_total',0)}</div><div class="kpi-label">Shadow IT Identified</div></div>
  <div class="kpi"><div class="kpi-value">{data.get('shadow_it_rate',0)}%</div><div class="kpi-label">Shadow IT Remediated</div></div>
  <div class="kpi"><div class="kpi-value critical">{data.get('darkweb_alerts_critical',0)}</div><div class="kpi-label">Critical Dark Web Alerts</div></div>
  <div class="kpi"><div class="kpi-value">{data.get('credential_exposures',0)}</div><div class="kpi-label">Credential Exposures</div></div>
  <div class="kpi"><div class="kpi-value">{data.get('brand_alerts',0)}</div><div class="kpi-label">Brand/Fraud Alerts</div></div>
</div>

<h2>AI-Generated Analysis</h2>
<div class="narrative">{narrative}</div>

{f'''<h2>Top Vulnerabilities</h2>
<table>
<tr><th>CVE ID</th><th>CVSS</th><th>In KEV</th><th>Status</th></tr>
{vuln_rows}
</table>''' if top_vulns else ''}

<div class="footer">
  Confidential — {title} | AI-Powered EASM &amp; CTI Platform | {report_type} Report
</div>
</body>
</html>"""
