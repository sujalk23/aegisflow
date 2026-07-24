from soar.actions import SOARActions

class PlaybookRunner:
    def __init__(self):
        self.actions = SOARActions()

    def execute_playbook(self, alerts):
        executed_count = 0
        for alert in alerts:
            severity = alert.get("severity", "LOW")
            target_ip = alert.get("target_ip")

            if severity == "HIGH":
                print(f"\n[SOAR TRIGGER] Executing High Severity Playbook for {target_ip}...")
                self.actions.block_ip(target_ip)
                self.actions.notify_admin(alert)
                executed_count += 1
            elif severity == "MEDIUM":
                print(f"\n[SOAR TRIGGER] Executing Medium Severity Playbook for {target_ip}...")
                self.actions.notify_admin(alert)
                executed_count += 1

        return executed_count
