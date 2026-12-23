from app.parser import parse_line
from app.detector import run_detections
from app.rules import load_rules

RULES = load_rules("rules.yaml")


# ---------- Helpers ----------

def make_failures(ip, count):
    """Build `count` failed root logins from one IP, one second apart."""
    return [
        f"Nov  4 10:00:{i + 1:02d} web01 sshd[100{i}]: Failed password for root from {ip} port 4000{i} ssh2"
        for i in range(count)
    ]


def events_from(lines):
    """Parse log lines into events, skipping lines that don't match."""
    return [e for e in (parse_line(line) for line in lines) if e]


# ---------- Parser tests ----------

def test_parses_failed_password():
    e = parse_line("Nov  4 10:02:13 web01 sshd[1210]: Failed password for root from 203.0.113.45 port 40122 ssh2")
    assert e["event_type"] == "ssh_failed_password"
    assert e["user"] == "root"
    assert e["src_ip"] == "203.0.113.45"


def test_invalid_user_is_classified_first():
    e = parse_line("Nov  4 10:02:19 web01 sshd[1211]: Failed password for invalid user admin from 203.0.113.45 port 40125 ssh2")
    assert e["event_type"] == "ssh_failed_invalid_user"


def test_ignores_unrelated_lines():
    assert parse_line("Nov  4 10:30:00 web01 CRON[999]: session opened for user root") is None
    assert parse_line("total garbage") is None


# ---------- Detection tests ----------

def test_brute_force_detected():
    alerts = run_detections(events_from(make_failures("198.51.100.1", 5)), RULES)
    assert "SSH brute force" in [a["rule"] for a in alerts]


def test_no_alert_below_threshold():
    alerts = run_detections(events_from(make_failures("198.51.100.1", 4)), RULES)
    assert alerts == []


def test_successful_brute_force_is_critical():
    lines = make_failures("198.51.100.2", 6)
    lines.append("Nov  4 10:00:30 web01 sshd[2000]: Accepted password for root from 198.51.100.2 port 50000 ssh2")
    alerts = run_detections(events_from(lines), RULES)

    critical = [a for a in alerts if a["rule"] == "Successful brute force"]
    assert len(critical) == 1
    assert critical[0]["severity"] == "critical"
    assert critical[0]["user"] == "root"


def test_sudo_on_shadow_is_critical():
    line = "Nov  4 10:14:02 web01 sudo:    bob : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/cat /etc/shadow"
    alerts = run_detections(events_from([line]), RULES)
    assert alerts[0]["rule"] == "Unauthorized sudo attempt"
    assert alerts[0]["severity"] == "critical"