import argparse
import json
from pathlib import Path

from .analyzer import analyze_log


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze web and auth logs for suspicious activity.")
    parser.add_argument("logfile", help="Path to an access or auth log file")
    parser.add_argument("--json", action="store_true", help="Print full JSON output")
    args = parser.parse_args()

    log_text = Path(args.logfile).read_text(encoding="utf-8")
    report = analyze_log(log_text)

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    summary = report["summary"]
    print("TraceGuard report")
    print(f"Events: {summary['events']}")
    print(f"Unique IPs: {summary['uniqueIps']}")
    print(f"Findings: {summary['findings']}")
    print(f"Overall risk: {summary['overallRisk']}/100")
    print()

    for finding in report["findings"]:
        print(f"[{finding['severity'].upper()}] {finding['title']} - {finding['ip']} ({finding['count']} events)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
