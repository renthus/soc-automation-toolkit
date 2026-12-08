import json
import re
from collections import Counter
from typing import Dict, List, Tuple

LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"(?P<method>\S+)\s+(?P<path>\S+)[^"]*"\s+(?P<status>\d{3})'
)


def analyze_access_log(log_path: str, dos_threshold: int = 50) -> Dict:
    ip_counts = Counter()
    status_counts = Counter()
    path_counts = Counter()
    total_lines = 0

    with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            total_lines += 1
            match = LOG_PATTERN.match(line.strip())
            if not match:
                continue
            ip_counts[match.group("ip")] += 1
            status_counts[match.group("status")] += 1
            path_counts[match.group("path")] += 1

    suspect_dos: List[Tuple[str, int]] = [
        (ip, count) for ip, count in ip_counts.most_common() if count >= dos_threshold
    ]
    return {
        "log_file": log_path,
        "total_events": total_lines,
        "unique_ips": len(ip_counts),
        "dos_threshold": dos_threshold,
        "top_ips": ip_counts.most_common(10),
        "status_codes": dict(status_counts.most_common()),
        "top_paths": path_counts.most_common(5),
        "suspect_dos_ips": suspect_dos,
    }


def print_soc_summary(report: Dict) -> None:
    print("=" * 64)
    print(f"SOC LOG ANALYSIS REPORT | {report['log_file']}")
    print("=" * 64)
    print(f"Total events : {report['total_events']}")
    print(f"Unique IPs   : {report['unique_ips']}")
    print(f"Status codes : {report['status_codes']}")
    print("\nTop Source IPs:")
    for ip, count in report["top_ips"]:
        flag = "  [!] POTENTIAL DoS" if count >= report["dos_threshold"] else ""
        print(f"  - {ip:<18} {count:>6} requests{flag}")

    if report["suspect_dos_ips"]:
        print(f"\n[!] ALERT: {len(report['suspect_dos_ips'])} IP(s) exceeded DoS threshold ({report['dos_threshold']}).")
    else:
        print(f"\n[OK] No IP exceeded DoS threshold ({report['dos_threshold']}).")


def export_report(report: Dict, output_path: str) -> None:
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"[+] Report exported to {output_path}")
