
import io
from contextlib import redirect_stdout
from urllib.parse import urlsplit

from flask import Flask, request, jsonify
from vulnscan import scan_website

app = Flask(__name__)

ALLOWED_TARGETS = {
    "127.0.0.1",
    "localhost"
}


@app.route("/")
def home():
    return jsonify({
        "tool": "VulnScan Lite",
        "status": "Running",
        "message": "Welcome to VulnScan Lite API"
    })


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "status": "healthy",
        "service": "VulnScan Lite Backend"
    })


@app.route("/api/scan", methods=["POST"])
def start_scan():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON request"}), 400

    target = data.get("url", "")

    if not isinstance(target, str) or not target.strip():
        return jsonify({"error": "Website URL is required"}), 400

    target = target.strip()

    if "://" not in target:
        target = "http://" + target

    parsed = urlsplit(target)

    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.port not in (None, 80, 443)
        or parsed.query
        or parsed.fragment
    ):
        return jsonify({"error": "Invalid website URL"}), 400

    if parsed.hostname.lower() not in ALLOWED_TARGETS:
        return jsonify({
            "error": "Target is not in the approved testing list"
        }), 403

    try:
        output = io.StringIO()

        with redirect_stdout(output):
            overall_risk, risk_score, findings = scan_website(target)

        return jsonify({
            "status": "completed",
            "website": target,
            "overall_risk": overall_risk,
            "risk_score": risk_score,
            "security_score": 100 - risk_score,
            "total_findings": len(findings),
            "findings": findings,
            "scan_report": output.getvalue()
        }), 200

    except Exception:
        app.logger.exception("Scan failed")
        return jsonify({
            "status": "failed",
            "error": "The scan could not be completed."
        }), 500


if __name__ == "__main__":
    app.run(debug=True)
