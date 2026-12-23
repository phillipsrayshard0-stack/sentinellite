from collections import defaultdict
from datetime import datetime, timedelta

from app.parser import parse_line
from app.rules import load_rules

FAILED_LOGIN_TYPES = {"ssh_failed_password", "ssh_failed_invalid_user"}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def to_datetime(value, year = 2026):
    """Turn 'Nov 4 10:02:13' into a real datetime so we can do time math."""
    if isinstance(value, datetime):
        return value
    return datetime.strptime(f"{year} {value}", "%Y %b %d %H:%M:%S")


def load_events(path):
    """Red a log file and return a list of parsed events."""
    events = []
    with open(path) as f:
        for line in f:
            event = parse_line(line.rstrip("\n"))
            if event:
                events.append(event)
    return events

def detect_brute_force(events, rule):
    threshold = rule["threshold"]
    window = timedelta(minutes=rule["window_minutes"])
    failures = defaultdict(list)
    for event in events:
        if event["event_type"] in FAILED_LOGIN_TYPES:
            failures[event["src_ip"]].append(to_datetime(event["time"]))
            
    alerts = []
    for ip, times in failures.items():
        times.sort()
        best_count, best_start, best_end = 0, 0, 0
        start = 0
        for end in range(len(times)):
            while times[end] - times[start] > window:
                start += 1
            count = end - start + 1
            if count > best_count:
                best_count, best_start, best_end = count, start, end
                    
                    
        if best_count >= threshold:
            alerts.append({
                "rule": "SSH brute force",
                "severity": rule["severity"],
                "mitre": rule["mitre"],
                "src_ip": ip,
                "count": best_count,
                "first_seen": times[best_start],
                "last_seen": times[best_end],
            })
    return alerts



def detect_successful_brute_force(events, rule):
    threshold = rule["threshold"]
    lookback = timedelta(minutes=rule["lookback_minutes"])
    alerts = []
    for event in events:
        if event["event_type"] != "ssh_login_success":
            continue
        
        ip = event["src_ip"]
        login_time = to_datetime(event["time"])
        
        earlier_failures =[
            e for e in events
            if e["event_type"] in FAILED_LOGIN_TYPES
            and e["src_ip"] == ip
            and login_time - lookback <= to_datetime(e["time"]) < login_time
        ]


        if len(earlier_failures) >= threshold:
            alerts.append({
                "rule": "Successful brute force",
                "severity": rule["severity"],
                "mitre": rule["mitre"],
                "src_ip": ip, 
                "user": event["user"],
                "count": len(earlier_failures),
                "first_seen": to_datetime(earlier_failures[0]["time"]),
                "last_seen": login_time,
            })
    return alerts



def detect_privilege_escalation(events, rule):
    sensitive_files = rule["sensitive_files"]
    alerts = [ ]
    for event in events:
        if event["event_type"] not in ("sudo_denied", "sudo_command"):
            continue
        
        command = event["detail"] or ""
        sensitive = any(path in command for path in sensitive_files)
        
        if event["event_type"] == "sudo_denied":
            name = "Unauthorized sudo attempt"
            severity = rule["denied_sensitive_severity"] if sensitive else rule["denied_severity"]
        elif sensitive:
            name = "Sensitive file accessed with sudo"
            severity = rule["allowed_sensitive_severity"]
        else:
            continue
        
        alerts.append({
            "rule": name,
            "severity": severity,
            "mitre": rule["mitre"],
            "user": event["user"],
            "command": command,
            "time": to_datetime(event["time"]),
        })
    return alerts


DETECTORS = {
    "brute_force": detect_brute_force,
    "successful_brute_force": detect_successful_brute_force,
    "privilege_escalation": detect_privilege_escalation,
}

def run_detections(events, rules):
    """Run every enabled rule and return all alerts, worst first."""
    alerts = []
    for name, detector in DETECTORS.items():
        rule = rules.get(name)
        if rule is None or not rule.get("enabled", False):
            continue
        alerts.extend(detector(events, rule))
        
    alerts.sort(key=lambda a: SEVERITY_ORDER[a["severity"]])
    return alerts

def format_alert(a):
    """Turn an alert dictionary into one readable line."""
    label = f"[{a['severity'].upper()}] {a['rule']} ({a['mitre']})"
    
    if "command" in a:
        verb = "tried to run" if a["rule"] == "Unauthorized sudo attempt" else "ran"
        return f"{label}: user {a['user']} {verb} '{a['command']}' at {a['time']:%H:%M:%S}"
    
    who = f" (logged in as {a['user']})" if "user" in a else ""
    return (f"{label} from {a['src_ip']}{who}: {a['count']} failed logins between "
            f"{a['first_seen']:%H:%M:%S} and {a['last_seen']:%H:%M:%S}")
    

if __name__ == "__main__":
    rules = load_rules()
    events = load_events("../sample_logs/auth.log")
    print(f"Loaded {len(events)} security events and {len(rules)} rules")
    
    alerts = run_detections(events, rules)
    print(f"{len(alerts)} alerts(s):")
    for a in alerts:
        print(" " + format_alert(a))

            