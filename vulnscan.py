
import json
import html
import ssl
import socket
import certifi
import requests

from io import StringIO
from contextlib import redirect_stdout
from datetime import datetime, timezone
from urllib.parse import urlsplit

from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch


# ==========================================
# SSL CERTIFICATE CHECK
# ==========================================

def check_ssl(hostname):

    print("\n===== SSL CERTIFICATE REPORT =====")

    try:
        context = ssl.create_default_context(
            cafile=certifi.where()
        )

        with socket.create_connection(
            (hostname, 443), timeout=10
        ) as connection:

            with context.wrap_socket(
                connection, server_hostname=hostname
            ) as secure_connection:

                certificate = secure_connection.getpeercert()

        expiry = ssl.cert_time_to_seconds(
            certificate["notAfter"]
        )

        expiry_date = datetime.fromtimestamp(
            expiry, timezone.utc
        )

        remaining = expiry_date - datetime.now(timezone.utc)

        print("Certificate issuer:", certificate.get("issuer"))
        print("Valid until:", expiry_date)
        print("Days remaining:", remaining.days)

        if remaining.total_seconds() < 0:
            print("[WARNING] Certificate expired")
        else:
            print("[OK] Certificate is currently valid")

    except (OSError, ssl.SSLError, ValueError, KeyError) as error:
        print("[ERROR] SSL check failed:", error)


# ==========================================
# WEBSITE SCANNER
# ==========================================

def scan_website(url):

    print("\n================================")
    print("         VULNSCAN LITE")
    print("================================")

    try:

        response = requests.get(
            url,
            timeout=10,
            allow_redirects=False
        )

        print("\n===== WEBSITE INFORMATION =====")
        print("Website:", url)
        print("Final URL:", response.url)
        print("Status Code:", response.status_code)
        print("HTTPS Enabled:", response.url.startswith("https://"))
        print("Content Type:", response.headers.get(
            "Content-Type", "Not disclosed"
        ))
        print("Server:", response.headers.get(
            "Server", "Not disclosed"
        ))

        print("\n===== SECURITY HEADER ANALYSIS =====")

        security_headers = [
            "Content-Security-Policy",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Strict-Transport-Security"
        ]

        findings = []

        severity = {
            "Content-Security-Policy": "MEDIUM",
            "X-Frame-Options": "LOW",
            "X-Content-Type-Options": "LOW",
            "Strict-Transport-Security": "MEDIUM"
        }

        for header in security_headers:

            if header in response.headers:
                print("[PRESENT]", header)

            elif (
                header == "Strict-Transport-Security"
                and not response.url.startswith("https://")
            ):
                print("[SKIPPED] HSTS: Website is not using HTTPS")

            else:
                print("[MISSING]", header)

                findings.append({
                    "name": header,
                    "risk": severity[header]
                })

        print("\n===== RISK CLASSIFICATION =====")

        if not findings:
            print("[OK] No missing security headers detected.")

        else:
            for finding in findings:
                print(
                    "[" + finding["risk"] + "]",
                    finding["name"]
                )

        print("\nTotal findings:", len(findings))

        low_count = sum(
            1 for f in findings if f["risk"] == "LOW"
        )

        medium_count = sum(
            1 for f in findings if f["risk"] == "MEDIUM"
        )

        print("\n===== RISK SUMMARY =====")
        print("LOW Risk:", low_count)
        print("MEDIUM Risk:", medium_count)
        print("Total Findings:", len(findings))

        # OVERALL RISK RATING

        if medium_count > 0:
            overall_risk = "MEDIUM"
            risk_score = 50

        elif low_count > 0:
            overall_risk = "LOW"
            risk_score = 25

        else:
            overall_risk = "LOW"
            risk_score = 0

        security_score = 100 - risk_score

        print("\n===== OVERALL RISK RATING =====")
        print("Overall Risk:", overall_risk)
        print("Risk Score:", risk_score, "/ 100")
        print("Security Score:", security_score, "/100")

        # SSL CHECK

        hostname = urlsplit(response.url).hostname

        if hostname and response.url.startswith("https://"):
            check_ssl(hostname)

        print("\n================================")
        print("          SCAN COMPLETED")
        print("================================")

        return overall_risk, risk_score, findings

    except requests.exceptions.RequestException as error:

        print("\nWebsite request failed:", error)

        return "Scan Failed", 0, []


# ==========================================
# HTML REPORT GENERATOR
# ==========================================

def generate_html_report(
    target,
    overall_risk,
    risk_score,
    security_score,
    report
):

    safe_report = html.escape(report)
    safe_target = html.escape(target)

    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>VulnScan Lite Report</title>

        <style>
            body {{
                font-family: Arial, sans-serif;
                background: #f1f5f9;
                padding: 30px;
            }}

            .container {{
                background: white;
                padding: 25px;
                border-radius: 12px;
                max-width: 850px;
                margin: auto;
            }}

            h1 {{
                color: #0f172a;
            }}

            .score {{
                background: #e2e8f0;
                padding: 15px;
                border-radius: 8px;
                margin: 15px 0;
            }}

            pre {{
                white-space: pre-wrap;
                overflow-wrap: anywhere;
                background: #f8fafc;
                padding: 15px;
                border-radius: 8px;
            }}
        </style>
    </head>

    <body>
        <div class="container">

            <h1>VulnScan Lite</h1>
            <h2>Website Security Report</h2>

            <p><b>Website:</b> {safe_target}</p>

            <div class="score">
                <h3>Overall Risk: {overall_risk}</h3>
                <p>Risk Score: {risk_score}/100</p>
                <p>Security Score: {security_score}/100</p>
            </div>

            <h3>Detailed Scan Results</h3>
            <pre>{safe_report}</pre>

        </div>
    </body>
    </html>
    """

    filename = "vulnscan_report.html"

    with open(filename, "w", encoding="utf-8") as file:
        file.write(html_content)

    print("[OK] HTML report saved:", filename)


# ==========================================
# PDF REPORT GENERATOR
# ==========================================

def generate_pdf_report(
    target,
    overall_risk,
    risk_score,
    security_score,
    report
):

    filename = "vulnscan_report.pdf"

    pdf = SimpleDocTemplate(
        filename,
        pagesize=A4
    )

    styles = getSampleStyleSheet()
    content = []

    content.append(
        Paragraph("VulnScan Lite", styles["Title"])
    )

    content.append(Spacer(1, 0.3 * inch))

    content.append(
        Paragraph("Website Security Report", styles["Heading2"])
    )

    content.append(Spacer(1, 0.2 * inch))

    content.append(
        Paragraph(
            "Website: " + html.escape(target),
            styles["Normal"]
        )
    )

    content.append(
        Paragraph(
            "Overall Risk: " + overall_risk,
            styles["Normal"]
        )
    )

    content.append(
        Paragraph(
            f"Risk Score: {risk_score}/100",
            styles["Normal"]
        )
    )

    content.append(
        Paragraph(
            f"Security Score: {security_score}/100",
            styles["Normal"]
        )
    )

    content.append(Spacer(1, 0.3 * inch))

    content.append(
        Paragraph("Detailed Scan Results", styles["Heading2"])
    )

    safe_report = html.escape(report)

    for line in safe_report.splitlines():

        if line.strip():

            content.append(
                Paragraph(line, styles["Code"])
            )

            content.append(Spacer(1, 4))

    pdf.build(content)

    print("[OK] PDF report saved:", filename)


# ==========================================
# MAIN PROGRAM AND REPORT GENERATION
# ==========================================

if __name__ == "__main__":

    target = input("Enter website URL: ").strip()

    if not target.startswith(("https://", "http://")):
        target = "https://" + target

    report_buffer = StringIO()

    with redirect_stdout(report_buffer):

        overall_risk, risk_score, findings = scan_website(target)

    security_score = 100 - risk_score

    report = report_buffer.getvalue()

    print(report)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    # SAVE TXT REPORT

    txt_filename = "vulnscan_report_" + timestamp + ".txt"

    with open(txt_filename, "w", encoding="utf-8") as file:
        file.write(report)

    print("[OK] TXT report saved:", txt_filename)

    # CREATE JSON REPORT

    json_report = {
        "tool": "VulnScan Lite",
        "version": "3.0",
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "overall_risk": overall_risk,
        "security_score": security_score,
        "risk_score": risk_score,
        "website": target,
        "total_findings": len(findings),
        "findings": findings,
        "report": report
    }

    json_filename = "vulnscan_report_" + timestamp + ".json"

    with open(json_filename, "w", encoding="utf-8") as file:
        json.dump(json_report, file, indent=4)

    print("[OK] JSON report saved:", json_filename)

    # GENERATE HTML REPORT

    generate_html_report(
        target,
        overall_risk,
        risk_score,
        security_score,
        report
    )

    # GENERATE PDF REPORT

    generate_pdf_report(
        target,
        overall_risk,
        risk_score,
        security_score,
        report
    )
