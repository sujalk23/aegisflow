# 🛡️ AegisFlow | Lightweight SIEM & SOAR Platform

AegisFlow is a lightweight, real-time SIEM/SOAR engine built with Python and Flask.

## Key Features
- **Real-Time Log Ingestion**: Parses normalized JSON event logs.
- **Threshold Detection Engine**: Evaluates time-windowed rules against security events.
- **Automated SOAR Actions**: Executes system-level iptables rules and webhooks upon threat detection.
- **Interactive Security Dashboard**: Real-time metrics powered by Flask and Chart.js.
- **Custom Rule Builder**: Create and hot-reload custom YAML detection rules on the fly.
- **Incident Reporting**: Export active security alerts directly to CSV.
