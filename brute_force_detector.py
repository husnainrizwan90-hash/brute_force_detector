"""
Brute-Force Attack Detector
---------------------------
Reads a server login log, finds IP addresses that failed to log in
too many times in a short time, and writes a security report.

Usage:
    python brute_force_detector.py --demo            (makes a fake log and scans it)
    python brute_force_detector.py --log auth.log    (scans your own log)
"""

import argparse
import random
import re
from collections import defaultdict
from datetime import datetime, timedelta

# --- Settings you can change ---
MAX_FAILS = 5           # this many failures...
WINDOW_MINUTES = 2      # ...inside this many minutes = attack

# Matches lines like:
# 2026-12-13 10:15:02 sshd Failed password for root from 45.12.9.7
FAIL_PATTERN = re.compile(
    r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) .*Failed password for (\S+) from (\d+\.\d+\.\d+\.\d+)"
)


def make_demo_log(path="demo_auth.log"):
    """Creates a fake log: normal users plus two attackers."""
    start = datetime(2026, 12, 13, 10, 0, 0)
    lines = []
    # Normal users who sometimes mistype their password
    for i in range(20):
        t = start + timedelta(minutes=random.randint(0, 120))
        ip = f"192.168.1.{random.randint(2, 30)}"
        lines.append((t, f"{t:%Y-%m-%d %H:%M:%S} sshd Failed password for alice from {ip}"))
    # Attacker 1: hammers the 'root' account
    for i in range(40):
        t = start + timedelta(minutes=30, seconds=i * 3)
        lines.append((t, f"{t:%Y-%m-%d %H:%M:%S} sshd Failed password for root from 45.12.9.7"))
    # Attacker 2: tries many usernames
    for i, user in enumerate(["admin", "test", "oracle", "ubuntu", "guest", "pi", "user"]):
        t = start + timedelta(minutes=75, seconds=i * 10)
        lines.append((t, f"{t:%Y-%m-%d %H:%M:%S} sshd Failed password for {user} from 103.77.4.200"))
    lines.sort(key=lambda x: x[0])
    with open(path, "w") as f:
        f.write("\n".join(text for _, text in lines) + "\n")
    print(f"[+] Demo log created: {path}")
    return path


def parse_log(path):
    """Returns {ip: [(time, username), ...]} for every failed login."""
    attempts = defaultdict(list)
    with open(path) as f:
        for line in f:
            m = FAIL_PATTERN.search(line)
            if m:
                time = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
                attempts[m.group(3)].append((time, m.group(2)))
    return attempts


def detect(attempts):
    """Flags IPs with MAX_FAILS failures inside WINDOW_MINUTES."""
    window = timedelta(minutes=WINDOW_MINUTES)
    alerts = []
    for ip, events in attempts.items():
        events.sort()
        for i in range(len(events)):
            # count failures that fall inside the window starting at event i
            group = [e for e in events[i:] if e[0] - events[i][0] <= window]
            if len(group) >= MAX_FAILS:
                users = sorted({u for _, u in events})
                alerts.append({
                    "ip": ip,
                    "total_fails": len(events),
                    "first_seen": events[0][0],
                    "users_tried": users,
                    "severity": "HIGH" if len(events) >= 20 else "MEDIUM",
                })
                break
    return alerts


def write_report(alerts, path="security_report.txt"):
    lines = ["BRUTE-FORCE DETECTION REPORT", "=" * 32,
             f"Rule: {MAX_FAILS}+ failed logins within {WINDOW_MINUTES} minutes",
             f"Attackers found: {len(alerts)}", ""]
    for a in sorted(alerts, key=lambda x: -x["total_fails"]):
        lines += [f"[{a['severity']}] {a['ip']}",
                  f"   Failed logins : {a['total_fails']}",
                  f"   First seen    : {a['first_seen']}",
                  f"   Usernames hit : {', '.join(a['users_tried'])}",
                  f"   Action        : sudo ufw deny from {a['ip']}", ""]
    text = "\n".join(lines)
    with open(path, "w") as f:
        f.write(text)
    print(text)
    print(f"[+] Report saved: {path}")


def main():
    parser = argparse.ArgumentParser(description="Brute-force attack detector")
    parser.add_argument("--log", help="path to a login log file")
    parser.add_argument("--demo", action="store_true", help="create and scan a fake log")
    args = parser.parse_args()

    if args.demo:
        log_path = make_demo_log()
    elif args.log:
        log_path = args.log
    else:
        parser.print_help()
        return

    alerts = detect(parse_log(log_path))
    write_report(alerts)


if __name__ == "__main__":
    main()