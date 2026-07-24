import yaml
from collections import defaultdict
from datetime import datetime, timedelta

class DetectionEngine:
    def __init__(self, rules_path="config/rules.yaml"):
        self.rules = self._load_rules(rules_path)

    def _load_rules(self, path):
        try:
            with open(path, "r") as f:
                data = yaml.safe_load(f)
                return data.get("rules", [])
        except Exception as e:
            print(f"Error loading rules: {e}")
            return []

    def evaluate_logs(self, logs):
        alerts = []
        ip_event_counts = defaultdict(list)

        for log in logs:
            source_ip = log.get("src_ip", "0.0.0.0")
            event_type = log.get("event_type", "")
            timestamp = datetime.fromisoformat(log.get("timestamp", datetime.utcnow().isoformat()))

            ip_event_counts[(source_ip, event_type)].append(timestamp)

        for rule in self.rules:
            target_event = rule.get("match")
            threshold = rule.get("threshold", 1)
            window_sec = rule.get("timeframe_seconds", 60)

            for (ip, event), timestamps in ip_event_counts.items():
                if event == target_event:
                    timestamps.sort()
                    for i in range(len(timestamps)):
                        window_start = timestamps[i]
                        window_end = window_start + timedelta(seconds=window_sec)
                        count = sum(1 for t in timestamps if window_start <= t <= window_end)

                        if count >= threshold:
                            alerts.append({
                                "rule_id": rule["id"],
                                "rule_name": rule["name"],
                                "severity": rule["severity"],
                                "target_ip": ip,
                                "event_count": count,
                                "description": rule["description"]
                            })
                            break
        return alerts
