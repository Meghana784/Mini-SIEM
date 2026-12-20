import json
import sqlite3
import time
from pathlib import Path

EVE_FILE = Path("/var/log/suricata/eve.json")
DB_FILE = Path("/mnt/minisiem/siem.db")


def get_severity(priority):
    mapping = {
        1: "HIGH",
        2: "MEDIUM",
        3: "LOW"
    }
    return mapping.get(priority, "MEDIUM")


def process_alert(event):
    alert = event.get("alert")

    if not alert:
        return False

    timestamp = event.get("timestamp", "")
    source_ip = event.get("src_ip", "Unknown")
    signature = alert.get("signature", "Unknown Suricata alert")
    signature_id = alert.get("signature_id", "Unknown")
    priority = alert.get("severity", 3)

    severity = get_severity(priority)
    rule = f"Suricata: {signature} (SID: {signature_id})"

    with sqlite3.connect(DB_FILE) as db:
        cursor = db.execute(
            """
            INSERT OR IGNORE INTO alerts (time, severity, rule, ip)
            VALUES (?, ?, ?, ?)
            """,
            (timestamp, severity, rule, source_ip)
        )

        return cursor.rowcount > 0


def main():
    print("Starting Suricata to Mini SIEM integration...")
    print("Reading:", EVE_FILE)

    if not EVE_FILE.exists():
        print("Error: Suricata EVE log not found.")
        return

    added = 0

    with EVE_FILE.open("r") as file:
        for line in file:
            try:
                event = json.loads(line)

                if event.get("event_type") == "alert":
                    if process_alert(event):
                        added += 1

            except (json.JSONDecodeError, sqlite3.Error) as error:
                print("Error:", error)

    print(f"Integration completed. New alerts added: {added}")


if __name__ == "__main__":
    main()
