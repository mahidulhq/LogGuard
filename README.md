# LogGuard

LogGuard is a lightweight, zero-dependency Python command-line utility for analyzing Linux SSH authentication logs (`auth.log` or exported `systemd` journal logs) to identify brute-force login attempts and targeted usernames.


## Architecture & Workflow

LogGuard operates as a read-only, single-pass log parser using only Python standard library modules (`argparse`, `collections`, `json`, `pathlib`, `re`). It requires no elevated privileges, background daemons, or firewall modifications.

1. **Input Ingestion:** Opens the target log file using UTF-8 encoding with error tolerance (`errors="ignore"`) to handle malformed or non-standard log entries without terminating.
2. **Pattern Matching:** Evaluates each line against a compiled regular expression designed for standard OpenSSH authentication failure entries:
   ```regex
   Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})

This extracts both valid and invalid targeted usernames alongside the source IPv4 address.
3. **Aggregation & Counting:** Tracks occurrence frequencies for source IP addresses and targeted usernames using `collections.Counter`.
4. **Threshold Filtering:** Evaluates counted IP addresses against the user-defined threshold (`--threshold`, default: `5`). Any IP address meeting or exceeding the threshold is classified as flagged.
5. **Report Generation:** Outputs the structured findings either as a formatted plain-text report to `stdout` or as serialized JSON (`--json`) for downstream automation.

## Requirements

* Python 3.7 or higher
* No external packages required


## Usage

### Basic Syntax

```bash
python3 logguard.py <logfile> [-t THRESHOLD | --threshold THRESHOLD] [--json]
```

### Arguments

| Argument | Type | Default | Description |
| --- | --- | --- | --- |
| `logfile` | Path | Required | Path to the SSH authentication log file to analyze. |
| `-t`, `--threshold` | Integer | `5` | Minimum number of failed login attempts required to flag an IP address. |
| `--json` | Flag | `False` | Emit analysis results in JSON format instead of plain text. |

### Examples

Analyze a log file with default settings (threshold of 5 attempts):

```bash
python3 logguard.py /var/log/auth.log
```

Analyze a log file with a stricter threshold of 3 attempts:

```bash
python3 logguard.py sample_auth.log --threshold 3
```

Output results as JSON for pipeline integration, SIEM ingestion, or automated alerting:

```bash
python3 logguard.py sample_auth.log --threshold 3 --json
```

Export and analyze logs on modern `systemd`-based Linux distributions (such as Kali Linux, Debian, or Ubuntu) where `/var/log/auth.log` may not be enabled by default:

```bash
journalctl -u ssh -n 500 --no-pager > live_ssh.log
python3 logguard.py live_ssh.log --threshold 3
```


## Output Formats

### Plain-Text Output

```text
=== LogGuard Security Report ===
File analyzed         : sample_auth.log
Total failed attempts : 7
Alert threshold       : 3 attempts

[!] Flagged IPs (Possible Brute-Force):
    - 203.0.113.45     (5 failed attempts)

[*] Top Targeted Usernames:
    - root             (4 attempts)
    - admin            (1 attempts)
    - test             (1 attempts)
    - ubuntu           (1 attempts)

```

### JSON Output

```json
{
  "file": "sample_auth.log",
  "total_failed_attempts": 7,
  "threshold": 3,
  "flagged_ips": {
    "203.0.113.45": 5
  },
  "top_targeted_users": {
    "root": 4,
    "admin": 1,
    "test": 1,
    "ubuntu": 1
  }
}

```



## Limitations

* **IPv4 Only:** The current regular expression matches IPv4 source addresses only; IPv6 addresses are not captured.
* **No Time-Windowing:** Attempt counts are aggregated across the entire input file rather than within a sliding time window.
* **Read-Only Scope:** LogGuard strictly performs passive analysis and does not execute active response measures (such as modifying `iptables`, `nftables`, or `ufw` rules).



## Comparison with Similar Tools

| Tool | Primary Function | Active Blocking | Operational Footprint |
| --- | --- | --- | --- |
| **LogGuard** | Passive SSH log triage and JSON reporting | No | Single Python script, zero dependencies |
| **Fail2Ban** | Automated intrusion prevention across services | Yes | Background daemon, requires root privileges |
| **CrowdSec** | Collaborative threat detection and blocking | Yes | Daemon with bouncers and community feeds |
| **SSHGuard** | Lightweight brute-force mitigation | Yes | Compiled C binary, daemon mode |
| **Logwatch** | General system-wide log digest reporting | No | Scheduled reporter across multiple services |
| **Wazuh / OSSEC** | Enterprise HIDS and SIEM platform | Yes | Full agent/manager infrastructure |