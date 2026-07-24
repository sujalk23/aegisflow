import json
import random
import time
from datetime import datetime

TARGET_IPS = ["192.168.1.50", "10.0.0.12", "172.16.0.4", "192.168.1.100"]
EVENT_TYPES = ["failed_login", "port_scan", "successful_login", "web_access"]

def generate_log_entry():
    event_type = random.choice(EVENT_TYPES)
    # Bias towards failed_login to trigger alerts frequently during demo
    if random.random() < 0.6:
        event_type = "failed_login"

    return {
        "timestamp": datetime.utcnow().isoformat(),
        "src_ip": random.choice(TARGET_IPS),
        "event_type": event_type,
        "protocol": "TCP",
        "port": 22 if event_type == "failed_login" else 80
    }

def start_simulation(interval=1):
    print("🚀 Attack Simulator running... Writing events to logs/events.log (Ctrl+C to stop)")
    with open("logs/events.log", "a") as f:
        while True:
            log_entry = generate_log_entry()
            f.write(json.dumps(log_entry) + "\n")
            f.flush()
            time.sleep(interval)

if __name__ == "__main__":
    start_simulation()
