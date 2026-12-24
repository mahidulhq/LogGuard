#!/usr/bin/env python3

import argparse
import ipaddress
import json
import re
from collections import Counter
from pathlib import Path

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

sshdFailurePattern = re.compile(
    r"\bsshd(?:\[\d+\])?:\s+Failed (?:password|keyboard-interactive(?:/pam)?) "
    r"for (?:invalid user )?(?P<user>\S+) from (?P<ip>(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)) "
    r"port \d+(?:\s+ssh2)?\s*$"
)


def sanitizeTerminalText(value: str) -> str:
    return "".join(
        ch if ch.isprintable() and ch not in "\r\n" else repr(ch)[1:-1]
        for ch in value
    )


def isValidIp(ipAddress: str) -> bool:
    try:
        ipaddress.ip_address(ipAddress)
        return True
    except ValueError:
        return False


def analyzeLog(logFilePath: Path, failedAttemptThreshold: int) -> dict:
    ipAddressAttemptCounts = Counter()
    usernameAttemptCounts = Counter()
    totalFailedAttempts = 0

    with logFilePath.open("r", encoding="utf-8", errors="ignore") as logFile:
        for logLine in logFile:
            failedLoginMatch = sshdFailurePattern.search(logLine)
            if not failedLoginMatch:
                continue

            ipAddress = failedLoginMatch.group("ip")
            username = failedLoginMatch.group("user")

            if not isValidIp(ipAddress):
                continue
            if not USERNAME_PATTERN.fullmatch(username):
                continue

            totalFailedAttempts += 1
            ipAddressAttemptCounts[ipAddress] += 1
            usernameAttemptCounts[username] += 1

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
    safeFile = sanitizeTerminalText(str(securityReport["file"]))
    print("\n=== LogGuard Security Report ===")
    print(f"File analyzed         : {safeFile}")
    print(f"Total failed attempts : {securityReport['total_failed_attempts']}")
    print(f"Alert threshold       : {securityReport['threshold']} attempts\n")

    if securityReport["flagged_ips"]:
        print("[!] Flagged IPs (Possible Brute-Force):")
        for ipAddress, attemptCount in securityReport["flagged_ips"].items():
            safeIp = sanitizeTerminalText(str(ipAddress))
            print(f"    - {safeIp:<16} ({attemptCount} failed attempts)")
    else:
        print("[+] No IPs exceeded the threshold.")

    if securityReport["top_targeted_users"]:
        print("\n[*] Top Targeted Usernames:")
        for username, attemptCount in securityReport["top_targeted_users"].items():
            safeUser = sanitizeTerminalText(str(username))
            print(f"    - {safeUser:<16} ({attemptCount} attempts)")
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
```[cite: 1, 5, 6]

After merging, re-run AI Scan on `main`. If **CWE-20 (#5)** still refuses to clear after a fresh scan on that commit, dismiss it then with the comment from earlier[cite: 5, 6].