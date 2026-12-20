import json
import sqlite3
import subprocess
import sys
from pathlib import Path

DB_FILE = "/mnt/minisiem/siem.db"
OUTPUT_DIR = "/tmp/suricata-offline"


def get_severity(priority):
    return {
        1: "HIGH",
        2: "MEDIUM",
        3: "LOW"
    }.get(priority, "MEDIUM")


def import_alerts(eve_file):
    added = 0

    with open(eve_file, "r") as file:
        for line in file:
            try:
                event = json.loads(line)

                if event.get("event_type") != "alert":
                    continue

                alert = event.get("alert", {})
                timestamp = event.get("timestamp", "")
                source_ip = event.get("src_ip", "Unknown")
                signature = alert.get("signature", "Unknown")
                sid = alert.get("signature_id", "Unknown")
                severity = get_severity(alert.get("severity", 3))

                rule = f"Suricata Offline: {signature} (SID: {sid})"

                with sqlite3.connect(DB_FILE) as db:
                    cursor = db.execute(
                        """
                        INSERT OR IGNORE INTO alerts
                        (time, severity, rule, ip)
                        VALUES (?, ?, ?, ?)
                        """,
                        (timestamp, severity, rule, source_ip)
                    )

                    added += cursor.rowcount

            except (json.JSONDecodeError, sqlite3.Error) as error:
                print("Error:", error)

    print("New offline alerts imported:", added)


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 suricata_offline.py <pcap_file>")
        return

    pcap_file = Path(sys.argv[1])

    if not pcap_file.is_file():
        print("PCAP file not found:", pcap_file)
        return

    Path(OUTPUT_DIR).mkdir(parents=True, exist_ok=True)

    print("Starting offline PCAP analysis...")
    print("PCAP file:", pcap_file)

    result = subprocess.run(
        [
            "sudo", "suricata",
            "-r", str(pcap_file.resolve()),
            "-c", "/etc/suricata/suricata.yaml",
            "-l", OUTPUT_DIR
        ],
        check=False
    )

    if result.returncode != 0:
        print("Suricata analysis failed. Check the output above.")
        return

    eve_file = Path(OUTPUT_DIR) / "eve.json"

    if eve_file.exists():
        import_alerts(eve_file)
        print("Offline analysis completed.")
    else:
        print("EVE output file was not created.")


if __name__ == "__main__":
    main()
