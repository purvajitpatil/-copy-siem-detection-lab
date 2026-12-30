"""Turn raw Linux logs and Windows event JSON into flat events the Sigma rules can read."""
import json
import re
from datetime import datetime, timezone

SYSLOG = re.compile(r"^(\w{3}\s+\d+ \d\d:\d\d:\d\d) (\S+) ([\w./-]+)(?:\[\d+\])?: (.*)$")
AUDIT_TIME = re.compile(r"msg=audit\((\d+\.\d+):\d+\)")
SSH = re.compile(r"^(Failed|Accepted) (\S+) for (?:invalid user )?(\S+) from (\S+) port \d+")
SUDO = re.compile(r"^\s*(\S+) : .*?USER=(\S+) ;.*?COMMAND=(.*)$")
GROUP_ADD = re.compile(r"^add '([^']+)' to group '([^']+)'")
NEW_USER = re.compile(r"^new user: name=([^,]+), UID=(\d+)")
AUDIT_FIELD = re.compile(r'(\w+)=("[^"]*"|\S+)')

SYSMON_CATEGORY = {"1": "process_creation", "10": "process_access", "13": "registry_set"}


def decode_audit_arg(value):
    """auditd quotes plain arguments and hex-encodes any that contain spaces or quotes."""
    if value.startswith('"'):
        return value.strip('"')
    try:
        return bytes.fromhex(value).decode("utf-8", "replace")
    except ValueError:
        return value


def parse_audit(line):
    stamp = AUDIT_TIME.search(line)
    if not stamp:
        return None
    event = {"product": "linux", "service": "auditd", "path": [],
             "time": datetime.fromtimestamp(float(stamp.group(1)), timezone.utc), "host": ""}
    for record in re.split(r"\s(?=type=[A-Z_]+ msg=)", line):
        fields = dict(AUDIT_FIELD.findall(record))
        kind = fields.get("type")
        if kind == "SYSCALL":
            for name in ("key", "exe", "auid", "uid"):
                event[name] = fields.get(name, "").strip('"')
        elif kind == "EXECVE":
            args = [fields[f"a{i}"] for i in range(int(fields["argc"])) if f"a{i}" in fields]
            event["command_line"] = " ".join(decode_audit_arg(a) for a in args)
        elif kind == "PATH" and "name" in fields:
            event["path"].append(decode_audit_arg(fields["name"]))
    return event


def parse_syslog(line, year):
    match = SYSLOG.match(line)
    if not match:
        return None
    stamp, host, program, message = match.groups()
    # Newer OpenSSH versions log as sshd-session instead of sshd.
    service = "sshd" if program.startswith("sshd") else program
    when = datetime.strptime(f"{year} {stamp}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
    event = {"product": "linux", "service": service, "time": when, "host": host, "message": message}
    if service == "sshd" and (m := SSH.match(message)):
        event.update(action=m[1].lower(), method=m[2], user=m[3], src_ip=m[4])
    elif service == "sudo" and (m := SUDO.match(message)):
        event.update(user=m[1], run_as=m[2], command=m[3])
    elif service == "usermod" and (m := GROUP_ADD.match(message)):
        event.update(user=m[1], group=m[2])
    elif service == "useradd" and (m := NEW_USER.match(message)):
        event.update(user=m[1], uid=m[2])
    return event


def parse_windows(line):
    win = json.loads(line)["win"]
    system, data = win["system"], win.get("eventdata", {})
    event = {name[0].upper() + name[1:]: value for name, value in data.items()}
    event.update(product="windows", host=system.get("computer", ""),
                 time=datetime.fromisoformat(system["systemTime"].replace("Z", "+00:00")))
    if system["channel"] == "Microsoft-Windows-Sysmon/Operational":
        event["service"] = "sysmon"
        event["category"] = SYSMON_CATEGORY.get(system["eventID"], "other")
    else:
        event["service"] = system["channel"].lower()
    return event


def parse_file(path):
    """Read one log file. Returns (events in time order, lines that could not be parsed)."""
    with open(path, encoding="utf-8") as handle:
        lines = [line.rstrip("\n") for line in handle if line.strip()]
    # Syslog has no year, so borrow it from auditd lines in the same file if there are any.
    audit = next((m for m in map(AUDIT_TIME.search, lines) if m), None)
    now = datetime.fromtimestamp(float(audit[1]), timezone.utc) if audit else datetime.now(timezone.utc)
    events, skipped = [], []
    for line in lines:
        if line.startswith("{"):
            event = parse_windows(line)
        elif line.startswith("type="):
            event = parse_audit(line)
        else:
            event = parse_syslog(line, now.year)
        if event:
            event["raw"] = line
            events.append(event)
        else:
            skipped.append(line)
    return sorted(events, key=lambda e: e["time"]), skipped
