import subprocess
import logging
import requests
import json

logging.basicConfig(filename="logs/soar_actions.log", level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")

# OPTIONAL: Replace this with your actual Discord or Slack webhook URL if you want live mobile push alerts
DISCORD_WEBHOOK_URL = ""

class SOARActions:
    @staticmethod
    def block_ip(ip_address):
        """Executes real system-level iptables blocking and logs the action."""
        log_msg = f"[ACTION TAKEN] Blocking target IP: {ip_address}"
        print(log_msg)
        logging.info(log_msg)
        
        try:
            # Executes real OS level firewall rule drop
            subprocess.run(["sudo", "iptables", "-A", "INPUT", "-s", ip_address, "-j", "DROP"], check=False)
            logging.info(f"Successfully applied iptables rule for {ip_address}")
        except Exception as e:
            logging.error(f"Failed to execute iptables command: {e}")
            
        return True

    @staticmethod
    def notify_admin(alert):
        """Dispatches local logs and sends outbound Webhook alerts to Discord/Slack."""
        log_msg = f"[NOTIFICATION SENT] High Severity Alert for IP {alert.get('target_ip')}: {alert.get('rule_name')}"
        print(log_msg)
        logging.info(log_msg)
        
        if DISCORD_WEBHOOK_URL:
            try:
                payload = {
                    "username": "AegisFlow SOAR Bot",
                    "embeds": [{
                        "title": f"🚨 {alert.get('rule_name')}",
                        "description": alert.get('description'),
                        "color": 15158332,
                        "fields": [
                            {"name": "Target IP", "value": alert.get('target_ip'), "inline": True},
                            {"name": "Severity", "value": alert.get('severity'), "inline": True},
                            {"name": "Event Count", "value": str(alert.get('event_count')), "inline": True}
                        ]
                    }]
                }
                requests.post(DISCORD_WEBHOOK_URL, json=payload, timeout=3)
            except Exception as e:
                logging.error(f"Webhook error: {e}")

        return True
