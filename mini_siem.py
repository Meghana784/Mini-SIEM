
import argparse
import ipaddress
import re
import sqlite3
import subprocess
import time

from collections import defaultdict, deque
from datetime import datetime, timedelta


# ---------------- CONFIGURATION ----------------

DB_NAME = "siem.db"
BRUTE_FORCE_LIMIT = 5
FAILURE_WINDOW = timedelta(minutes=5)

SQLI_PATTERN = re.compile(
    r"(\bunion\b.*\bselect\b|"
    r"\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|"
    r"'\s*or\s*'|"
    r"information_schema|"
    r"sleep\s*\(|"
    r"benchmark\s*\(|"
    r"drop\s+table|"
    r"insert\s+into)",
    re.IGNORECASE
)


# ---------------- DATABASE ----------------

def connect_db():
    db = sqlite3.connect(DB_NAME)

    db.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            time TEXT,
            severity TEXT,
            rule TEXT,
            ip TEXT,
            UNIQUE(time, rule, ip)
        )
    """)

    db.commit()
    return db


# ---------------- LOG READING ----------------

def read(path):
    if not path:
        return []

    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as file:
            return file.readlines()
    except FileNotFoundError:
        return []


def auth_time(text):
    if text[0].isdigit():
        return datetime.fromisoformat(text).replace(tzinfo=None)

    return datetime.strptime(
        f"{datetime.now().year} {text}",
        "%Y %b %d %H:%M:%S"
    )


# ---------------- SSH DETECTION ----------------

def check_auth(lines):
    failures = defaultdict(deque)
    alerts = []

    for line in lines:
        failed = re.search(
            r"(\w{3}\s+\d+\s+\d+:\d+:\d+).*Failed password.*from\s+(\d+\.\d+\.\d+\.\d+)",
            line
        )

        accepted = re.search(
            r"(\w{3}\s+\d+\s+\d+:\d+:\d+).*Accepted password.*from\s+(\d+\.\d+\.\d+\.\d+)",
            line
        )

        if failed:
            timestamp = auth_time(failed.group(1))
            ip = failed.group(2)

            failures[ip].append(timestamp)

            while failures[ip] and timestamp - failures[ip][0] > FAILURE_WINDOW:
                failures[ip].popleft()

            count = len(failures[ip])

            if count == 1:
                alerts.append((
                    timestamp,
                    "LOW",
                    "Single failed login attempt",
                    ip
                ))

            elif count == 3:
                alerts.append((
                    timestamp,
                    "MEDIUM",
                    "Multiple failed login attempts",
                    ip
                ))

            elif count == BRUTE_FORCE_LIMIT:
                alerts.append((
                    timestamp,
                    "HIGH",
                    "Brute force (T1110)",
                    ip
                ))

        elif accepted:
            timestamp = auth_time(accepted.group(1))
            ip = accepted.group(2)

            while failures[ip] and timestamp - failures[ip][0] > FAILURE_WINDOW:
                failures[ip].popleft()

            if len(failures[ip]) >= 3:
                alerts.append((
                    timestamp,
                    "CRITICAL",
                    "Login after failures (T1110)",
                    ip
                ))

            failures[ip].clear()

    return alerts
# ---------------- WEB ATTACK DETECTION ----------------

def check_web(lines):
    alerts = []

    for line in lines:
        match = re.search(
            r'^(\d{1,3}(?:\.\d{1,3}){3})\s+.*?\[(.*?)\]\s+"([^"]*)"',
            line
        )

        if not match:
            continue

        ip = match.group(1)
        log_time = match.group(2)
        request = match.group(3)

        if SQLI_PATTERN.search(request):
            timestamp = datetime.strptime(
                log_time,
                "%d/%b/%Y:%H:%M:%S %z"
            ).replace(tzinfo=None)

            alerts.append((
                timestamp,
                "HIGH",
                "SQL injection (T1190)",
                ip
            ))

    return alerts

# ---------------- FIREWALL ----------------

def firewall(action, ip):
    try:
        ipaddress.ip_address(ip)

        if action not in ("-I", "-D"):
            print("Invalid firewall action.")
            return False

        subprocess.run(
            ["sudo", "iptables", action, "INPUT",
             "-s", ip, "-j", "DROP"],
            check=True
        )
        return True

    except ValueError:
        print(f"Invalid IP address: {ip}")
        return False

    except (subprocess.CalledProcessError, FileNotFoundError):
        print(f"Firewall action failed for {ip}")
        return False

# ---------------- MAIN PROGRAM ----------------

def main():
    parser = argparse.ArgumentParser(
        description="Mini SIEM Security Monitoring System"
    )

    parser.add_argument("--auth", help="SSH authentication log")
    parser.add_argument("--web", help="Web access log")
    parser.add_argument("--watch", action="store_true",
                        help="Continuously monitor logs")
    parser.add_argument("--block", action="store_true",
                        help="Enable optional IP blocking")
    parser.add_argument("--allow", action="append", default=[],
                        help="IP addresses excluded from blocking")

    args = parser.parse_args()

    db = connect_db()

    allowed = {"127.0.0.1", "::1", *args.allow}
    blocked = set()

    try:
        while True:
            found = []

            if args.auth:
                found += check_auth(read(args.auth))

            if args.web:
                found += check_web(read(args.web))

            for when, severity, rule, ip in found:

                new = db.execute(
                    "INSERT OR IGNORE INTO alerts VALUES (?,?,?,?)",
                    (when.isoformat(), severity, rule, ip)
                ).rowcount

                if new:
                    print(
                        f"[{severity}] {rule} from {ip} at {when}",
                        flush=True
                    )

                    if args.block and ip not in allowed and ip not in blocked:
                        if firewall("-I", ip):
                            blocked.add(ip)

            db.commit()

            if not args.watch:
                break

            time.sleep(3)

    except KeyboardInterrupt:
        print("\nMonitoring stopped.")

    finally:
        for ip in blocked:
            firewall("-D", ip)

        db.close()


if __name__ == "__main__":
    main()
