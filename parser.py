import argparse
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

LOGON_TYPES = {
    "2": "Interactive",
    "3": "Network",
    "4": "Batch",
    "5": "Service",
    "7": "Unlock",
    "8": "NetworkCleartext",
    "9": "NewCredentials",
    "10": "RemoteDesktop",
    "11": "CachedInteractive",
}

# Why a 4625 logon failed
FAILURE_REASONS = {
    "0xc0000064": "Unknown user",
    "0xc000006a": "Wrong password",
    "0xc000006d": "Bad user name or password",
    "0xc000006f": "Outside allowed hours",
    "0xc0000070": "Workstation not allowed",
    "0xc0000071": "Password expired",
    "0xc0000072": "Account disabled",
    "0xc0000193": "Account expired",
    "0xc0000224": "Password change required",
    "0xc0000234": "Account locked out",
    "0xc000015b": "Logon type not granted",
}

SYSTEM_ACCOUNTS = {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON"}


def parse_args():
    p = argparse.ArgumentParser(description="Show Windows logon events and flag brute-force attempts.")
    p.add_argument("--count", type=int, default=500, help="newest events to read (default: 500)")
    p.add_argument("--hours", type=float, help="only events from the last N hours")
    p.add_argument("--user", help="only show this user name")
    p.add_argument("--ip", help="only show this source IP")
    p.add_argument("--all", action="store_true", help="include successful logons by system and machine accounts")
    p.add_argument("--threshold", type=int, default=5, help="failures that count as brute force (default: 5)")
    p.add_argument("--window", type=float, default=5, help="time window in minutes (default: 5)")
    return p.parse_args()


def build_query(hours=None):
    conditions = "(EventID=4624 or EventID=4625)"
    if hours:
        conditions += f" and TimeCreated[timediff(@SystemTime) <= {int(hours * 3600000)}]"
    return f"*[System[{conditions}]]"


def fetch_events(count, hours):
    cmd = ["wevtutil", "qe", "Security", f"/q:{build_query(hours)}",
           f"/c:{count}", "/rd:true", "/f:xml"]
    result = subprocess.run(cmd, capture_output=True, text=True, errors="ignore")

    if result.returncode != 0:
        message = result.stderr.strip()
        if result.returncode == 5:
            message += "\nRun this from a terminal opened as Administrator."
        sys.exit(f"Error reading the Security log: {message}")

    return parse_events(result.stdout)


def parse_events(xml_text):
    root = ET.fromstring(f"<Events>{xml_text}</Events>")
    events = []

    for event in root.findall("e:Event", NS):
        data = {d.get("Name"): d.text for d in event.findall("e:EventData/e:Data", NS)}
        stamp = event.find("e:System/e:TimeCreated", NS).get("SystemTime")
        # SystemTime is UTC; drop the fractional seconds before parsing
        time = datetime.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)

        # SubStatus is the specific reason; fall back to Status when it is empty
        code = (data.get("SubStatus") or "").lower()
        if code in ("", "0x0"):
            code = (data.get("Status") or "").lower()

        logon_type = data.get("LogonType") or "-"
        events.append({
            "time": time,
            "failed": event.find("e:System/e:EventID", NS).text == "4625",
            "user": data.get("TargetUserName") or "-",
            "ip": data.get("IpAddress") or "-",
            "logon_type": LOGON_TYPES.get(logon_type, logon_type),
            "reason": FAILURE_REASONS.get(code, code),
        })

    return sorted(events, key=lambda e: e["time"])


def detect_brute_force(events, threshold, window_minutes):
    """Return alerts. Events must be sorted oldest first."""
    window = timedelta(minutes=window_minutes)
    failures = defaultdict(deque)  # ("user" or "IP", value) -> recent failure times
    active = set()                 # keys already alerted for the current burst
    alerts = []

    for e in events:
        keys = [("user", e["user"].lower())]
        if e["ip"] not in ("-", "127.0.0.1", "::1"):
            keys.append(("IP", e["ip"]))

        for key in keys:
            recent = failures[key]
            while recent and e["time"] - recent[0] > window:
                recent.popleft()
            if len(recent) < threshold:
                active.discard(key)

            kind, value = key
            if e["failed"]:
                recent.append(e["time"])
                if len(recent) >= threshold and key not in active:
                    active.add(key)
                    alerts.append(f"{local(e['time'])}  BRUTE FORCE: {len(recent)} failed logons "
                                  f"for {kind} {value} within {window_minutes:g} min")
            elif key in active:
                active.discard(key)
                recent.clear()
                alerts.append(f"{local(e['time'])}  POSSIBLE BREACH: successful logon by {e['user']} "
                              f"from {e['ip']} after repeated failures for {kind} {value}")

    return alerts


def is_noise(e):
    """Routine successful logons made by Windows itself."""
    user = e["user"].upper()
    return not e["failed"] and (
        user in SYSTEM_ACCOUNTS or user.endswith("$") or user.startswith(("DWM-", "UMFD-")))


def local(time):
    return time.astimezone().strftime("%Y-%m-%d %H:%M:%S")


def main():
    args = parse_args()
    events = fetch_events(args.count, args.hours)

    # Detection looks at every event; the filters below only affect what is listed
    alerts = detect_brute_force(events, args.threshold, args.window)

    shown = [e for e in events
             if (args.all or not is_noise(e))
             and (not args.user or e["user"].lower() == args.user.lower())
             and (not args.ip or e["ip"] == args.ip)]

    print(f"{'TIME':<19}  {'RESULT':<7}  {'USER':<32}  {'SOURCE IP':<39}  {'LOGON TYPE':<17}  REASON")
    for e in shown:
        result = "FAILED" if e["failed"] else "OK"
        reason = e["reason"] if e["failed"] else ""
        print(f"{local(e['time']):<19}  {result:<7}  {e['user']:<32}  {e['ip']:<39}  {e['logon_type']:<17}  {reason}")

    failed = sum(e["failed"] for e in events)
    print(f"\nRead {len(events)} events ({failed} failed), listed {len(shown)}.")

    print(f"\nAlerts: {len(alerts)}")
    for alert in alerts:
        print("  " + alert)


if __name__ == "__main__":
    main()
