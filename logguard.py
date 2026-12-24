#!/usr/bin/env python3

import argparse
import ipaddress
import json
import os
import re
import stat
import unicodedata
from collections import Counter
from pathlib import Path
from typing import TextIO

MAX_LINE_LENGTH = 4096
MAX_TRACKED_KEYS = 100_000

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

# Anchored to standard RFC 3164 or ISO-8601 syslog headers so sshd must be the program field.
SSHD_FAILURE_PATTERN = re.compile(
    r"^(?:"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
    r"|"
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})"
    r")\s+\S+\s+sshd(?:\[\d+\])?:\s+"
    r"Failed (?:password|keyboard-interactive(?:/pam)?) "
    r"for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F:.]+) "
    r"port (?P<port>\d{1,5})(?:\s+ssh2)?\s*$"
)


def sanitize_terminal_text(value: str) -> str:
    """Neutralize control, format, and non-printable characters for safe terminal output."""
    sanitized = []
    for ch in value:
        category = unicodedata.category(ch)
        if ch.isprintable() and category[0] != "C" and category not in ("Zl", "Zp"):
            sanitized.append(ch)
        else:
            sanitized.append(f"\\x{ord(ch):02x}" if ord(ch) < 0x100 else f"\\u{ord(ch):04x}")
    return "".join(sanitized)


def parse_canonical_ip(raw_ip: str) -> str | None:
    """Validate and return the canonical string form of an IPv4 or IPv6 address."""
    try:
        return ipaddress.ip_address(raw_ip).compressed
    except ValueError:
        return None


def open_regular_file(log_file_path: Path) -> TextIO:
    """Open a regular file safely without following symlinks (prevents TOCTOU/FIFO hangs)."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(log_file_path, flags)
    except OSError as exc:
        safe_path = sanitize_terminal_text(str(log_file_path))
        raise SystemExit(f"Error: Unable to open file '{safe_path}': {exc.strerror}") from exc

    try:
        file_stat = os.fstat(fd)
        if not stat.S_ISREG(file_stat.st_mode):
            os.close(fd)
            safe_path = sanitize_terminal_text(str(log_file_path))
            raise SystemExit(f"Error: Path is not a regular file: '{safe_path}'")
        return os.fdopen(fd, "r", encoding="utf-8", errors="ignore")
    except Exception:
        os.close(fd)
        raise


def positive_int(value: str) -> int:
    """Argparse validator for positive integers."""
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid integer value: {value}") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("Threshold must be a positive integer (>= 1).")
    return parsed


def analyze_log(log_file_path: Path, failed_attempt_threshold: int) -> dict:
    ip_attempt_counts: Counter[str] = Counter()
    username_attempt_counts: Counter[str] = Counter()
    total_failed_attempts = 0

    with open_regular_file(log_file_path) as log_file:
        while True:
            log_line = log_file.readline(MAX_LINE_LENGTH + 1)
            if not log_line:
                break

            # Discard overly long lines to prevent memory/CPU exhaustion.
            if len(log_line) > MAX_LINE_LENGTH and not log_line.endswith("\n"):
                while True:
                    chunk = log_file.readline(MAX_LINE_LENGTH)
                    if not chunk or chunk.endswith("\n"):
                        break
                continue

            match = SSHD_FAILURE_PATTERN.match(log_line)
            if not match:
                continue

            port = int(match.group("port"))
            if not (1 <= port <= 65535):
                continue

            canonical_ip = parse_canonical_ip(match.group("ip"))
            if canonical_ip is None:
                continue

            username = match.group("user")
            if not USERNAME_PATTERN.fullmatch(username):
                continue

            total_failed_attempts += 1

            if canonical_ip in ip_attempt_counts or len(ip_attempt_counts) < MAX_TRACKED_KEYS:
                ip_attempt_counts[canonical_ip] += 1

            if username in username_attempt_counts or len(username_attempt_counts) < MAX_TRACKED_KEYS:
                username_attempt_counts[username] += 1

    flagged_ips = {
        ip_address: attempt_count
        for ip_address, attempt_count in ip_attempt_counts.most_common()
        if attempt_count >= failed_attempt_threshold
    }

    return {
        "file": str(log_file_path),
        "total_failed_attempts": total_failed_attempts,
        "threshold": failed_attempt_threshold,
        "flagged_ips": flagged_ips,
        "top_targeted_users": dict(username_attempt_counts.most_common(5)),
    }


def print_report(security_report: dict) -> None:
    safe_file = sanitize_terminal_text(str(security_report["file"]))
    print("\n=== LogGuard Security Report ===")
    print(f"File analyzed         : {safe_file}")
    print(f"Total failed attempts : {security_report['total_failed_attempts']}")
    print(f"Alert threshold       : {security_report['threshold']} attempts\n")

    if security_report["flagged_ips"]:
        print("[!] Flagged IPs (Possible Brute-Force):")
        for ip_address, attempt_count in security_report["flagged_ips"].items():
            safe_ip = sanitize_terminal_text(str(ip_address))
            print(f"    - {safe_ip:<16} ({attempt_count} failed attempts)")
    else:
        print("[+] No IPs exceeded the threshold.")

    if security_report["top_targeted_users"]:
        print("\n[*] Top Targeted Usernames:")
        for username, attempt_count in security_report["top_targeted_users"].items():
            safe_user = sanitize_terminal_text(str(username))
            print(f"    - {safe_user:<16} ({attempt_count} attempts)")
    print()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Analyze SSH auth logs for brute-force login attempts."
    )
    parser.add_argument("logfile", type=Path, help="Path to the auth.log file")
    parser.add_argument(
        "-t",
        "--threshold",
        type=positive_int,
        default=5,
        help="Failed attempts threshold (default: 5, must be >= 1)",
    )
    parser.add_argument(
        "--json", action="store_true", help="Output results in JSON format"
    )
    args = parser.parse_args()

    security_report = analyze_log(args.logfile, args.threshold)
    if args.json:
        print(json.dumps(security_report, indent=2))
    else:
        print_report(security_report)


if __name__ == "__main__":
    main()