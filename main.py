import argparse
import re
import sys
from collections import Counter
from ipaddress import ip_address
from pathlib import Path

SSH_EVENT = re.compile(
    r"(?:^|\s)(?:sshd|sshd-session)(?:\[\d+\])?:\s+"
    r"(Failed|Accepted)\s+\S+\s+for\s+"
    r"(?:invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+\d+\b"
)
FAILURE_THRESHOLD = 3


def analyze(lines):
    failures_by_ip = Counter()
    pending_failures = Counter()
    successes = 0
    alerts = []

    for number, line in enumerate(lines, start=1):
        event = SSH_EVENT.search(line)
        if event is None:
            continue

        result, username, address = event.groups()
        try:
            ip = str(ip_address(address))
        except ValueError:
            continue

        key = (username, ip)
        if result == "Failed":
            failures_by_ip[ip] += 1
            pending_failures[key] += 1
        else:
            successes += 1
            previous_failures = pending_failures.pop(key, 0)
            if previous_failures >= FAILURE_THRESHOLD:
                alerts.append((number, username, ip, previous_failures))

    return failures_by_ip, successes, alerts


def main():
    parser = argparse.ArgumentParser(description="Review OpenSSH authentication logs.")
    parser.add_argument("log", help="path to a text log or - to read from stdin")
    args = parser.parse_args()

    try:
        if args.log == "-":
            failures, successes, alerts = analyze(sys.stdin)
        else:
            with Path(args.log).open(encoding="utf-8", errors="replace") as source:
                failures, successes, alerts = analyze(source)
    except (OSError, UnicodeError) as error:
        parser.exit(1, f"Could not read log: {error}\n")

    print(f"Failed logins: {sum(failures.values())}")
    print(f"Successful logins: {successes}")
    if not failures and not successes:
        print("No supported OpenSSH authentication events found.")

    print("\nTop source IPs by failed logins")
    for ip, total in failures.most_common(5):
        print(f"  {ip} — {total}")
    if not failures:
        print("  No failed logins found.")

    print(f"\nActivity to review: {len(alerts)}")
    for line, username, ip, total in alerts:
        print(f"  Line {line} — {username} ({ip}) logged in after {total} failures.")


if __name__ == "__main__":
    main()
