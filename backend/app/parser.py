import re

# A pattern describing the start of every log line:
# "Nov  4 10:02:13 web01 sshd[1210]: <message>"
HEADER_RE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s(?P<time>\d{2}:\d{2}:\d{2})\s"
    r"(?P<host>\S+)\s(?P<process>[\w\-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
)


def parse_header(line):
    """Split one log line into its parts. Returns None if it doesn't match."""
    match = HEADER_RE.match(line)
    if match is None:
        return None
    return match.groupdict()


# One pattern for each kind of security event we care about.
# Order matters: more specific patterns must come first.
EVENT_PATTERNS = [
    ("ssh_failed_invalid_user", re.compile(
        r"Failed password for invalid user (?P<user>\S+) from (?P<ip>[\d.]+) port (?P<port>\d+)")),
    ("ssh_failed_password", re.compile(
        r"Failed password for (?P<user>\S+) from (?P<ip>[\d.]+) port (?P<port>\d+)")),
    ("ssh_invalid_user", re.compile(
        r"Invalid user (?P<user>\S+) from (?P<ip>[\d.]+) port (?P<port>\d+)")),
    ("ssh_login_success", re.compile(
        r"Accepted (?P<method>\w+) for (?P<user>\S+) from (?P<ip>[\d.]+) port (?P<port>\d+)")),
    ("sudo_denied", re.compile(
        r"(?P<user>\S+) : user NOT in sudoers.*COMMAND=(?P<command>.*)$")),
    ("sudo_command", re.compile(
        r"(?P<user>\S+) : TTY=.*COMMAND=(?P<command>.*)$")),
]


def classify(message):
    """Work out what kind of event a message is. Returns (event_type, fields)."""
    for event_type, pattern in EVENT_PATTERNS:
        match = pattern.search(message)
        if match:
            return event_type, match.groupdict()
    return None, {}


def parse_line(line):
    """Turn one raw log line into a clean event dictionary, or None."""
    header = parse_header(line)
    if header is None:
        return None

    event_type, fields = classify(header["message"])
    if event_type is None:
        return None

    return {
        "time": f'{header["month"]} {header["day"]} {header["time"]}',
        "host": header["host"],
        "event_type": event_type,
        "user": fields.get("user"),
        "src_ip": fields.get("ip"),
        "port": fields.get("port"),
        "detail": fields.get("command") or fields.get("method"),
    }



if __name__ == "__main__":
    with open("../sample_logs/auth.log") as f:
        for line in f:
            event = parse_line(line.rstrip("\n"))
            if event:
                print(event["event_type"], event["user"], event["src_ip"], event["detail"])
    