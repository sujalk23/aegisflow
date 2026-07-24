import json
import os
from datetime import datetime

class LogIngestor:
    def __init__(self, log_file_path="logs/events.log"):
        self.log_file_path = log_file_path
        os.makedirs(os.path.dirname(self.log_file_path), exist_ok=True)

    def parse_log_line(self, raw_line):
        """Parses JSON formatted security log strings."""
        try:
            log_data = json.loads(raw_line.strip())
            if "timestamp" not in log_data:
                log_data["timestamp"] = datetime.utcnow().isoformat()
            return log_data
        except json.JSONDecodeError:
            return None

    def read_latest_logs(self):
        """Reads all logs from the active log file."""
        if not os.path.exists(self.log_file_path):
            return []
        
        parsed_logs = []
        with open(self.log_file_path, "r") as f:
            for line in f:
                parsed = self.parse_log_line(line)
                if parsed:
                    parsed_logs.append(parsed)
        return parsed_logs
