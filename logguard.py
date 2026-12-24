#!/usr/bin/env python3

import argparse
import ipaddress
import json
import re
from collections import Counter
from pathlib import Path

sshdFailurePattern = re.compile(
    r"\bsshd(?:\[\d+\])?:\s+Failed (?:password|keyboard-interactive(?:/pam)?) "
    r"for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) "
    r"port \d+(?:\s+ssh2)?\s*$"
)


def analyzeLog(logFilePath: Path, failedAttemptThreshold: int) -> dict:
    ipAddressAttemptCounts = Counter()
    usernameAttemptCounts = Counter()
    totalFailedAttempts = 0

    with logFilePath.open("r", encoding="utf-8", errors="ignore") as logFile:
        for logLine in logFile:
            failedLoginMatch = sshdFailurePattern.search(logLine)
            if failedLoginMatch:
                ipAddress = failedLoginMatch.group("ip")
                try:
                    ipaddress.ip_address(ipAddress)
                except ValueError:
                    continue
                totalFailedAttempts += 1
                ipAddressAttemptCounts[ipAddress] += 1
                usernameAttemptCounts[failedLoginMatch.group("user")] += 1

    flaggedIpAddresses = {
        ipAddress: attemptCount
        for ipAddress, attemptCount in ipAddressAttemptCounts.most_common()
        if attemptCount >= failedAttemptThreshold
    }

    return {
        "file": str(logFilePath),
        "total_failed_attempts": totalFailedAttempts,
        "threshold": failedAttemptThreshold,
        "flagged_ips": flaggedIpAddresses,
        "top_targeted_users": dict(usernameAttemptCounts.most_common(5)),
    }


def printReport(securityReport: dict) -> None:
    print(f"\n=== LogGuard Security Report ===")
    print(f"File analyzed         : {securityReport['file']}")
    print(f"Total failed attempts : {securityReport['total_failed_attempts']}")
    print(f"Alert threshold       : {securityReport['threshold']} attempts\n")

    if securityReport["flagged_ips"]:
        print("[!] Flagged IPs (Possible Brute-Force):")
        for ipAddress, attemptCount in securityReport["flagged_ips"].items():
            print(f"    - {ipAddress:<16} ({attemptCount} failed attempts)")
    else:
        print("[+] No IPs exceeded the threshold.")

    if securityReport["top_targeted_users"]:
        print("\n[*] Top Targeted Usernames:")
        for username, attemptCount in securityReport["top_targeted_users"].items():
            print(f"    - {username:<16} ({attemptCount} attempts)")
    print()


def main() -> None:
    argumentParser = argparse.ArgumentParser(
        description="Analyze SSH auth logs for brute-force login attempts."
    )
    argumentParser.add_argument("logfile", type=Path, help="Path to the auth.log file")
    argumentParser.add_argument(
        "-t", "--threshold", type=int, default=5, help="Failed attempts threshold (default: 5)"
    )
    argumentParser.add_argument(
        "--json", action="store_true", help="Output results in JSON format"
    )
    parsedArguments = argumentParser.parse_args()

    if not parsedArguments.logfile.exists():
        raise SystemExit(f"Error: File not found: {parsedArguments.logfile}")

    securityReport = analyzeLog(parsedArguments.logfile, parsedArguments.threshold)
    if parsedArguments.json:
        print(json.dumps(securityReport, indent=2))
    else:
        printReport(securityReport)


if __name__ == "__main__":
    main()