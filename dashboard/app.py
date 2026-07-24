import sys
import os
import yaml
import csv
from io import StringIO

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from flask import Flask, render_template, jsonify, request, Response
from core.ingestion import LogIngestor
from core.detection import DetectionEngine
from soar.runner import PlaybookRunner

app = Flask(__name__)
ingestor = LogIngestor()
detection_engine = DetectionEngine()
soar_runner = PlaybookRunner()

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/data")
def api_data():
    logs = ingestor.read_latest_logs()
    alerts = detection_engine.evaluate_logs(logs)
    soar_runner.execute_playbook(alerts)
    
    # Calculate chart analytics
    severity_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    ip_distribution = {}
    
    for alert in alerts:
        sev = alert.get("severity", "LOW")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        ip = alert.get("target_ip", "Unknown")
        ip_distribution[ip] = ip_distribution.get(ip, 0) + 1

    return jsonify({
        "total_logs": len(logs),
        "total_alerts": len(alerts),
        "alerts": alerts[-10:],
        "recent_logs": logs[-10:],
        "analytics": {
            "severity": severity_counts,
            "ips": ip_distribution
        }
    })

@app.route("/api/rules/add", methods=["POST"])
def add_rule():
    """Custom Rule Builder Endpoint - Hot Reloads rules into engine."""
    data = request.json
    rule_file = "config/rules.yaml"
    
    existing = {"rules": []}
    if os.path.exists(rule_file):
        with open(rule_file, "r") as f:
            existing = yaml.safe_load(f) or {"rules": []}
            
    existing["rules"].append(data)
    
    with open(rule_file, "w") as f:
        yaml.dump(existing, f)
        
    # Hot-reload detection engine with the new rule
    detection_engine.rules = detection_engine._load_rules(rule_file)
    return jsonify({"status": "success", "message": "New rule created and reloaded!"})

@app.route("/export/csv")
def export_csv():
    """Export Active Alerts to CSV."""
    logs = ingestor.read_latest_logs()
    alerts = detection_engine.evaluate_logs(logs)
    
    si = StringIO()
    cw = csv.writer(si)
    cw.writerow(["Rule ID", "Rule Name", "Severity", "Target IP", "Event Count", "Description"])
    
    for a in alerts:
        cw.writerow([a['rule_id'], a['rule_name'], a['severity'], a['target_ip'], a['event_count'], a['description']])
        
    output = Response(si.getvalue(), mimetype="text/csv")
    output.headers["Content-Disposition"] = "attachment; filename=aegisflow_alerts.csv"
    return output

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
