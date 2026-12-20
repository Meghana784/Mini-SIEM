import json
import sqlite3
import time

EVE_FILE = "/var/log/suricata/eve.json"
DB_FILE = "/mnt/minisiem/siem.db"


def get_severity(priority):
    return {
        1: "HIGH",
        2: "MEDIUM",
        3: "LOW"
    }.get(priority, "MEDIUM")


def save_alert(event):
    alert = event.get("alert", {})

    if not alert:
        return

    timestamp = event.get("timestamp", "")
    source_ip = event.get("src_ip", "Unknown")
    signature = alert.get("signature", "Unknown")
    sid = alert.get("signature_id", "Unknown")
    severity = get_severity(alert.get("severity", 3))

    rule = f"Suricata: {signature} (SID: {sid})"

    with sqlite3.connect(DB_FILE) as db:
        db.execute(
            """
            INSERT OR IGNORE INTO alerts
            (time, severity, rule, ip)
            VALUES (?, ?, ?, ?)
            """,
            (timestamp, severity, rule, source_ip)
        )


def main():
    print("Suricata live monitoring started...")
    print("Waiting for new alerts...")

    with open(EVE_FILE, "r") as file:
        file.seek(0, 2)

        while True:
            line = file.readline()

            if not line:
                time.sleep(1)
                continue

            try:
                event = json.loads(line)

                if event.get("event_type") == "alert":
                    save_alert(event)
                    print(
                        "New alert:",
                        event.get("alert", {}).get("signature")
                    )

            except (json.JSONDecodeError, sqlite3.Error) as error:
                print("Error:", error)


if __name__ == "__main__":
    main()
