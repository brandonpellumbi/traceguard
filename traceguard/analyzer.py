import re
from collections import Counter, defaultdict
from datetime import datetime
from typing import Dict, Iterable, List, Optional

from .rules import (
    LOGIN_PATH_KEYWORDS,
    RISK_WEIGHTS,
    SCANNER_USER_AGENTS,
    SUSPICIOUS_PATH_KEYWORDS,
)

ACCESS_LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+)(?: (?P<protocol>[^"]+))?" '
    r"(?P<status>\d{3}) (?P<size>\S+)"
    r'(?: "(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)")?'
)

AUTH_LOG_PATTERN = re.compile(
    r"(?P<time>\w+\s+\d+\s+\d+:\d+:\d+) (?P<host>\S+) sshd.*"
    r"Failed password.* from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)


def _parse_access_time(raw: str) -> Optional[str]:
    try:
        value = datetime.strptime(raw, "%d/%b/%Y:%H:%M:%S %z")
        return value.isoformat()
    except ValueError:
        return raw


def _contains_any(value: str, needles: Iterable[str]) -> bool:
    clean = value.lower()
    return any(needle.lower() in clean for needle in needles)


def parse_line(line: str) -> Optional[Dict[str, object]]:
    """Parse one access or auth log line into a normalized event."""
    access_match = ACCESS_LOG_PATTERN.match(line.strip())
    if access_match:
        data = access_match.groupdict()
        return {
            "source": "access",
            "ip": data["ip"],
            "time": _parse_access_time(data["time"]),
            "method": data["method"],
            "path": data["path"],
            "status": int(data["status"]),
            "size": 0 if data["size"] == "-" else int(data["size"]),
            "user_agent": data.get("user_agent") or "",
            "raw": line.rstrip(),
        }

    auth_match = AUTH_LOG_PATTERN.match(line.strip())
    if auth_match:
        data = auth_match.groupdict()
        return {
            "source": "auth",
            "ip": data["ip"],
            "time": data["time"],
            "method": "SSH",
            "path": "ssh-auth",
            "status": 401,
            "size": 0,
            "user_agent": "sshd",
            "raw": line.rstrip(),
        }

    return None


def _finding(kind: str, title: str, ip: str, severity: str, evidence: List[Dict[str, object]]) -> Dict[str, object]:
    return {
        "kind": kind,
        "title": title,
        "ip": ip,
        "severity": severity,
        "risk": RISK_WEIGHTS[kind],
        "count": len(evidence),
        "evidence": evidence[:6],
    }


def analyze_log(log_text: str) -> Dict[str, object]:
    events = [event for event in (parse_line(line) for line in log_text.splitlines()) if event]
    by_ip: Dict[str, List[Dict[str, object]]] = defaultdict(list)
    for event in events:
        by_ip[str(event["ip"])].append(event)

    findings: List[Dict[str, object]] = []

    for ip, ip_events in by_ip.items():
        login_failures = [
            event for event in ip_events
            if event["status"] in (401, 403) and _contains_any(str(event["path"]), LOGIN_PATH_KEYWORDS)
        ]
        if len(login_failures) >= 3:
            findings.append(_finding(
                "brute_force",
                "Repeated failed login attempts",
                ip,
                "high",
                login_failures,
            ))

        probes = [
            event for event in ip_events
            if _contains_any(str(event["path"]), SUSPICIOUS_PATH_KEYWORDS)
        ]
        if probes:
            findings.append(_finding(
                "path_probe",
                "Sensitive path probing",
                ip,
                "medium" if len(probes) < 3 else "high",
                probes,
            ))

        scanner_events = [
            event for event in ip_events
            if _contains_any(str(event["user_agent"]), SCANNER_USER_AGENTS)
        ]
        if scanner_events:
            findings.append(_finding(
                "scanner_agent",
                "Scanner-like user agent",
                ip,
                "high",
                scanner_events,
            ))

        not_found = [event for event in ip_events if event["status"] == 404]
        if len(not_found) >= 4:
            findings.append(_finding(
                "error_burst",
                "High 404 burst from one IP",
                ip,
                "medium",
                not_found,
            ))

        suspicious_methods = [
            event for event in ip_events
            if event["method"] not in ("GET", "POST", "HEAD", "OPTIONS", "SSH")
        ]
        if suspicious_methods:
            findings.append(_finding(
                "suspicious_method",
                "Unusual HTTP method",
                ip,
                "medium",
                suspicious_methods,
            ))

    risk_by_ip: Dict[str, int] = defaultdict(int)
    for finding in findings:
        multiplier = 1 + min(finding["count"], 8) / 12
        risk_by_ip[str(finding["ip"])] += round(finding["risk"] * multiplier)

    top_ips = [
        {
            "ip": ip,
            "events": len(ip_events),
            "risk": min(100, risk_by_ip.get(ip, 0)),
            "status_counts": dict(Counter(str(event["status"]) for event in ip_events)),
        }
        for ip, ip_events in by_ip.items()
    ]
    top_ips.sort(key=lambda item: (item["risk"], item["events"]), reverse=True)

    status_counts = Counter(str(event["status"]) for event in events)
    method_counts = Counter(str(event["method"]) for event in events)
    overall_risk = min(100, sum(item["risk"] for item in top_ips))

    timeline = [
        {
            "time": event["time"],
            "ip": event["ip"],
            "method": event["method"],
            "path": event["path"],
            "status": event["status"],
            "user_agent": event["user_agent"],
        }
        for event in events[:160]
    ]

    return {
        "summary": {
            "events": len(events),
            "parsedLines": len(events),
            "uniqueIps": len(by_ip),
            "findings": len(findings),
            "overallRisk": overall_risk,
            "statusCounts": dict(status_counts),
            "methodCounts": dict(method_counts),
        },
        "findings": sorted(findings, key=lambda item: (item["risk"], item["count"]), reverse=True),
        "topIps": top_ips[:10],
        "timeline": timeline,
    }
