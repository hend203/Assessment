"""Parsing and risk-detection engine for router/syslog files.

This module has no third-party dependencies and no I/O side effects, so it is
used both by the Task 1 CLI (analyzer.py) and by the Task 2 Flask platform.

Pipeline:
    parse_files() / parse_text()  ->  list of normalized event dicts
    detect_all(events)            ->  list of findings (one per detected risk)
    mark_event_risks()            ->  copies the worst related risk onto each event
    summarize_findings()          ->  rows for risk_report.csv / risk_summary table
"""
import re
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

TS_FORMAT = "%Y-%m-%d %H:%M:%S"

CATEGORIES = ["Interface", "BGP", "CPU", "Thermal", "SNMP/Security", "Other"]
RISK_ORDER = {"None": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}

# ---- tunable thresholds (taken from the assessment text) --------------------
FLAP_WINDOW = timedelta(minutes=5)         # down -> up within 5 min = flap
FLAP_REPEAT_WINDOW = timedelta(hours=1)    # >= 2 flaps per hour -> Medium
BGP_UP_DOWN_WINDOW = timedelta(minutes=10)  # established -> down within 10 min
BGP_DAILY_DOWN_LIMIT = 2                   # more than 2 down events per day
CPU_SPIKE_THRESHOLD = 80                   # strictly greater than 80 %
CPU_CRITICAL_THRESHOLD = 95                # >= 95 % -> Critical
CPU_REPEAT_LIMIT = 2                       # more than 2 spikes per hour -> High
# ---- assumptions made where the assessment does not give a number -----------
SNMP_DISTRIBUTED_MIN_SOURCES = 3           # >= 3 distinct IPs in a day -> Medium
THERMAL_SLOW_RECOVERY = timedelta(minutes=5)     # -> Medium
THERMAL_VERY_SLOW_RECOVERY = timedelta(minutes=15)  # or never recovered -> High
INPUT_ERRORS_MEDIUM_COUNT = 3              # >= 3 input-error messages/day -> Medium

LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})\s+"
    r"(?P<device>\S+)\s+(?P<severity>[A-Za-z]+)\s+(?P<message>.+?)\s*$"
)
IP = r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
RE_IF_STATE = re.compile(r"Interface\s+(?P<ifname>\S+)\s+changed state to\s+(?P<state>up|down)", re.I)
RE_IF_PROTO = re.compile(r"Interface\s+(?P<ifname>\S+)\s+line protocol is\s+(?P<state>up|down)", re.I)
RE_IF_ERRORS = re.compile(r"Interface\s+(?P<ifname>\S+)\s+input errors", re.I)
RE_IF_ANY = re.compile(r"Interface\s+(?P<ifname>\S+)", re.I)
RE_BGP = re.compile(r"BGP neighbor\s+" + IP + r"\s+(?P<state>established|went down)", re.I)
RE_BGP_ANY = re.compile(r"BGP neighbor\s+" + IP, re.I)
RE_CPU_EXCEEDED = re.compile(r"CPU utili[sz]ation exceeded\s+(?P<pct>\d+(?:\.\d+)?)\s*%", re.I)
RE_CPU_NORMAL = re.compile(r"CPU utili[sz]ation returned to normal", re.I)
RE_TEMP = re.compile(r"Temperature sensor\s+(?P<sensor>\S+)\s+(?P<state>exceeded threshold|returned to normal)", re.I)
RE_SNMP = re.compile(r"SNMP authentication failure from\s+" + IP, re.I)


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------
def classify(message):
    """Return the category-specific fields for one log message."""
    out = {"category": "Other", "event_type": "other", "interface": None,
           "bgp_neighbor": None, "source_ip": None, "threshold": None, "sensor": None}
    if (m := RE_IF_STATE.search(message)):
        out.update(category="Interface", event_type=f"interface_{m['state'].lower()}", interface=m["ifname"])
    elif (m := RE_IF_PROTO.search(message)):
        out.update(category="Interface", event_type=f"line_protocol_{m['state'].lower()}", interface=m["ifname"])
    elif (m := RE_IF_ERRORS.search(message)):
        out.update(category="Interface", event_type="input_errors", interface=m["ifname"])
    elif (m := RE_IF_ANY.search(message)):
        out.update(category="Interface", event_type="interface_other", interface=m["ifname"])
    elif (m := RE_BGP.search(message)):
        out.update(category="BGP", bgp_neighbor=m["ip"],
                   event_type="bgp_established" if m["state"].lower() == "established" else "bgp_down")
    elif (m := RE_BGP_ANY.search(message)):
        out.update(category="BGP", event_type="bgp_other", bgp_neighbor=m["ip"])
    elif (m := RE_CPU_EXCEEDED.search(message)):
        out.update(category="CPU", event_type="cpu_exceeded", threshold=float(m["pct"]))
    elif RE_CPU_NORMAL.search(message):
        out.update(category="CPU", event_type="cpu_normal")
    elif (m := RE_TEMP.search(message)):
        out.update(category="Thermal", sensor=m["sensor"],
                   event_type="temp_exceeded" if m["state"].lower().startswith("exceeded") else "temp_normal")
    elif (m := RE_SNMP.search(message)):
        out.update(category="SNMP/Security", event_type="snmp_auth_failure", source_ip=m["ip"])
    return out


def parse_line(line, source_file="", lineno=0):
    """Parse one syslog line. Returns an event dict, or None if the line is not a log record."""
    m = LINE_RE.match(line.strip())
    if not m:
        return None
    try:
        ts = datetime.strptime(m["ts"].replace("T", " "), TS_FORMAT)
    except ValueError:
        return None
    event = {"timestamp": ts, "device": m["device"], "severity": m["severity"].upper(),
             "message": m["message"], "source_file": source_file, "lineno": lineno,
             "risk_level": "None", "duration_seconds": None}
    event.update(classify(m["message"]))
    return event


def parse_text(text, source_file=""):
    """Parse a whole log text. Returns (events, skipped_lines)."""
    events, skipped = [], []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        ev = parse_line(line, source_file, lineno)
        if ev is None:
            skipped.append((source_file, lineno, line.strip()[:80]))
        else:
            events.append(ev)
    return events, skipped


def find_log_files(folder, patterns=("*.log", "*.txt")):
    folder = Path(folder)
    files = set()
    for pattern in patterns:
        files.update(p for p in folder.glob(pattern) if p.is_file())
    return sorted(files)


def assign_ids(events):
    """Sort chronologically (logs are not guaranteed to be ordered) and number the events."""
    events.sort(key=lambda e: (e["timestamp"], e["source_file"], e["lineno"]))
    for i, ev in enumerate(events, start=1):
        ev["id"] = i
    return events


def parse_files(paths):
    """Parse many files. Returns (events, skipped_lines)."""
    events, skipped = [], []
    for path in paths:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        ev, sk = parse_text(text, Path(path).name)
        events.extend(ev)
        skipped.extend(sk)
    return assign_ids(events), skipped


# --------------------------------------------------------------------------
# Detection helpers
# --------------------------------------------------------------------------
def _fmt(dt):
    return dt.strftime(TS_FORMAT)


def _max_in_window(times, window):
    """Largest number of timestamps that fall inside any sliding window shorter than `window`."""
    times = sorted(times)
    best = left = 0
    for right, t in enumerate(times):
        while t - times[left] >= window:
            left += 1
        best = max(best, right - left + 1)
    return best


def _group(events, key):
    groups = defaultdict(list)
    for ev in events:
        groups[key(ev)].append(ev)
    return groups


def _finding(device, event, detail, evs, risk, reason, count=None):
    evs = sorted(evs, key=lambda e: e["timestamp"])
    return {"device": device, "event": event, "detail": detail,
            "count": count if count is not None else len(evs),
            "first_seen": evs[0]["timestamp"], "last_seen": evs[-1]["timestamp"],
            "risk": risk, "reason": reason, "event_ids": [e["id"] for e in evs]}


# --------------------------------------------------------------------------
# Detectors
# --------------------------------------------------------------------------
def detect_interface_flaps(events):
    findings = []
    iface = [e for e in events if e["category"] == "Interface" and e["interface"]]
    for (device, ifname, day), evs in _group(iface, lambda e: (e["device"], e["interface"], e["timestamp"].date())).items():
        evs.sort(key=lambda e: e["timestamp"])
        flaps, pending = [], None
        for ev in evs:
            if ev["event_type"] == "interface_down":
                pending = pending or ev            # keep the first "down" of an outage
            elif ev["event_type"] == "interface_up" and pending:
                if ev["timestamp"] - pending["timestamp"] <= FLAP_WINDOW:
                    flaps.append((pending, ev))
                pending = None
        if not flaps:
            continue
        repeated = _max_in_window([d["timestamp"] for d, _ in flaps], FLAP_REPEAT_WINDOW) >= 2
        risk = "Medium" if repeated else "Low"
        reason = (f"{len(flaps)} flap(s) on {day}; repeated within 1 hour" if repeated
                  else f"{len(flaps)} flap(s) on {day}; no repetition within 1 hour")
        findings.append(_finding(device, "Interface Flap", ifname,
                                 [e for pair in flaps for e in pair], risk, reason, count=len(flaps)))

    for (device, ifname, day), evs in _group(
            [e for e in iface if e["event_type"] == "input_errors"],
            lambda e: (e["device"], e["interface"], e["timestamp"].date())).items():
        risk = "Medium" if len(evs) >= INPUT_ERRORS_MEDIUM_COUNT else "Low"
        findings.append(_finding(device, "Interface Input Errors", ifname, evs, risk,
                                 f"{len(evs)} input-error message(s) on {day}"))
    return findings


def detect_bgp_instability(events):
    findings = []
    bgp = [e for e in events if e["category"] == "BGP" and e["bgp_neighbor"]]
    # (a) established -> down within 10 minutes, per device/neighbor
    for (device, neighbor, day), evs in _group(bgp, lambda e: (e["device"], e["bgp_neighbor"], e["timestamp"].date())).items():
        evs.sort(key=lambda e: e["timestamp"])
        pairs, est = [], None
        for ev in evs:
            if ev["event_type"] == "bgp_established":
                est = ev
            elif ev["event_type"] == "bgp_down" and est:
                if ev["timestamp"] - est["timestamp"] <= BGP_UP_DOWN_WINDOW:
                    pairs.append((est, ev))
                est = None
        if pairs:
            findings.append(_finding(device, "BGP Instability", neighbor,
                                     [e for p in pairs for e in p], "Medium",
                                     f"{len(pairs)} established->down transition(s) within 10 min on {day}",
                                     count=len(pairs)))
    # (b) more than two BGP down events per device per day
    downs = [e for e in bgp if e["event_type"] == "bgp_down"]
    for (device, day), evs in _group(downs, lambda e: (e["device"], e["timestamp"].date())).items():
        if len(evs) > BGP_DAILY_DOWN_LIMIT:
            neighbors = sorted({e["bgp_neighbor"] for e in evs})
            findings.append(_finding(device, "BGP Excessive Down Events", f"{day}: {len(evs)} down events",
                                     evs, "High",
                                     f"{len(evs)} BGP down events in one day across neighbor(s) {', '.join(neighbors)}"))
    return findings


def detect_cpu_spikes(events):
    findings = []
    spikes = [e for e in events if e["event_type"] == "cpu_exceeded"
              and e["threshold"] is not None and e["threshold"] > CPU_SPIKE_THRESHOLD]
    for (device, day), evs in _group(spikes, lambda e: (e["device"], e["timestamp"].date())).items():
        evs.sort(key=lambda e: e["timestamp"])
        peak = max(e["threshold"] for e in evs)
        busiest_hour = _max_in_window([e["timestamp"] for e in evs], timedelta(hours=1))
        risk, why = "Low", f"{len(evs)} spike(s) on {day}, peak {peak:g}%"
        if busiest_hour > CPU_REPEAT_LIMIT:
            risk, why = "High", why + f"; {busiest_hour} spikes within one hour"
        if peak >= CPU_CRITICAL_THRESHOLD:
            risk, why = "Critical", why + f"; peak >= {CPU_CRITICAL_THRESHOLD}%"
        findings.append(_finding(device, "CPU Spike", f"CPU > {CPU_SPIKE_THRESHOLD}%", evs, risk, why))
    return findings


def detect_snmp_failures(events):
    findings = []
    snmp = [e for e in events if e["event_type"] == "snmp_auth_failure"]
    for (device, ip), evs in _group(snmp, lambda e: (e["device"], e["source_ip"])).items():
        risk = "High" if len(evs) >= 2 else "Low"
        why = (f"source {ip} failed authentication {len(evs)} times (repeated source)" if risk == "High"
               else f"single failure from {ip}")
        findings.append(_finding(device, "SNMP Authentication Failure", ip, evs, risk, why))
    # many different sources against one device on the same day looks like probing
    for (device, day), evs in _group(snmp, lambda e: (e["device"], e["timestamp"].date())).items():
        sources = sorted({e["source_ip"] for e in evs})
        if len(sources) >= SNMP_DISTRIBUTED_MIN_SOURCES:
            findings.append(_finding(device, "SNMP Multi-Source Probing", f"{day}: {len(sources)} distinct sources",
                                     evs, "Medium", f"failures from {len(sources)} different IPs: {', '.join(sources)}"))
    return findings


def detect_thermal_alarms(events):
    findings = []
    thermal = [e for e in events if e["category"] == "Thermal" and e["sensor"]]
    for (device, sensor), evs in _group(thermal, lambda e: (e["device"], e["sensor"])).items():
        evs.sort(key=lambda e: e["timestamp"])
        durations, open_alarm, unrecovered = [], None, 0
        for ev in evs:
            if ev["event_type"] == "temp_exceeded":
                if open_alarm:                      # a new alarm before the old one recovered
                    unrecovered += 1
                open_alarm = ev
            elif ev["event_type"] == "temp_normal" and open_alarm:
                secs = int((ev["timestamp"] - open_alarm["timestamp"]).total_seconds())
                open_alarm["duration_seconds"] = secs
                durations.append(secs)
                open_alarm = None
        if open_alarm:
            unrecovered += 1
        alarms = [e for e in evs if e["event_type"] == "temp_exceeded"]
        longest = max(durations) if durations else 0
        if unrecovered or longest >= THERMAL_VERY_SLOW_RECOVERY.total_seconds():
            risk = "High"
        elif longest >= THERMAL_SLOW_RECOVERY.total_seconds():
            risk = "Medium"
        else:
            risk = "Low"
        avg = sum(durations) / len(durations) if durations else 0
        why = f"{len(alarms)} alarm(s); recovery avg {avg:.0f}s, max {longest}s"
        if unrecovered:
            why += f"; {unrecovered} without a 'returned to normal' message"
        findings.append(_finding(device, "Thermal Alarm", f"Sensor {sensor}", evs, risk, why, count=len(alarms)))
    return findings


def detect_all(events):
    """Run every detector. `events` must be sorted and carry an 'id'."""
    findings = []
    for fn in (detect_interface_flaps, detect_bgp_instability, detect_cpu_spikes,
               detect_snmp_failures, detect_thermal_alarms):
        findings.extend(fn(events))
    return findings


def mark_event_risks(events, findings):
    """Copy the worst related finding's risk onto each event (None if not involved in any finding)."""
    by_id = {e["id"]: e for e in events}
    for ev in events:
        ev["risk_level"] = "None"
    for f in findings:
        for eid in f["event_ids"]:
            ev = by_id.get(eid)
            if ev and RISK_ORDER[f["risk"]] > RISK_ORDER[ev["risk_level"]]:
                ev["risk_level"] = f["risk"]


# --------------------------------------------------------------------------
# Summary / recommendations
# --------------------------------------------------------------------------
RECOMMENDATIONS = {
    "Interface Flap": {
        "default": "Monitor the link; check cable/optic and duplex/speed settings if it recurs.",
        "Medium": "Repeated flaps: replace the cable/SFP, check for duplex mismatch, and review interface error counters.",
    },
    "Interface Input Errors": {
        "default": "Check cabling, optics and duplex/speed; clear counters and watch for growth.",
        "Medium": "Persistent input errors: replace the physical medium and open a ticket with the circuit provider if it is a WAN link.",
    },
    "BGP Instability": {
        "default": "Verify the peer's reachability, hold/keepalive timers and the underlying link; review the peer's logs.",
    },
    "BGP Excessive Down Events": {
        "default": "Several BGP sessions dropped in one day: check the uplink and CPU load, enable BFD/dampening and escalate to the routing team.",
    },
    "CPU Spike": {
        "default": "Identify the top processes ('show processes cpu sorted') and correlate with routing events.",
        "High": "Repeated CPU spikes: capture process-level CPU, check for routing churn or SNMP polling storms, and plan capacity.",
        "Critical": "CPU reached 95% or more: investigate immediately - risk of control-plane instability; consider CoPP and offloading polling.",
    },
    "SNMP Authentication Failure": {
        "default": "Confirm the source is a known NMS and that its community/credentials are correct.",
        "High": "Repeated failures from the same source: block it with an ACL or confirm the NMS credentials; rotate the SNMP community / move to SNMPv3.",
    },
    "SNMP Multi-Source Probing": {
        "default": "Many different sources are failing SNMP authentication: restrict SNMP to the NMS subnet with an ACL and review for scanning activity.",
    },
    "Thermal Alarm": {
        "default": "Check airflow, fans and room temperature; confirm the sensor returns to normal.",
        "Medium": "Slow thermal recovery: inspect fans/filters and rack airflow.",
        "High": "Thermal alarm did not recover quickly: dispatch on-site check now to avoid hardware shutdown.",
    },
}


def recommendation_for(event, risk):
    table = RECOMMENDATIONS.get(event, {})
    return table.get(risk) or table.get("default", "Review the related log entries.")


def summarize_findings(findings):
    """Merge findings with the same Device/Event/Event_Detail into one report row."""
    groups = defaultdict(list)
    for f in findings:
        groups[(f["device"], f["event"], f["detail"])].append(f)
    rows = []
    for (device, event, detail), fs in groups.items():
        worst = max(fs, key=lambda f: (RISK_ORDER[f["risk"]], f["last_seen"]))
        ordered = sorted(fs, key=lambda f: (-RISK_ORDER[f["risk"]], f["first_seen"]))
        reasons = list(dict.fromkeys(f["reason"] for f in ordered))   # worst first, de-duplicated
        rows.append({
            "device": device, "event": event, "event_detail": detail,
            "count": sum(f["count"] for f in fs),
            "first_seen": min(f["first_seen"] for f in fs),
            "last_seen": max(f["last_seen"] for f in fs),
            "risk_level": worst["risk"],
            "recommendation": recommendation_for(event, worst["risk"]),
            "reason": " | ".join(reasons),
        })
    rows.sort(key=lambda r: (-RISK_ORDER[r["risk_level"]], r["device"], r["first_seen"]))
    return rows


def analyze(events):
    """Convenience wrapper: detect, mark events, summarize. Returns (findings, summary_rows)."""
    findings = detect_all(events)
    mark_event_risks(events, findings)
    return findings, summarize_findings(findings)


# --------------------------------------------------------------------------
# Incident correlation (creative extra): group findings of one device that happen close together
# --------------------------------------------------------------------------
FAMILY = {"Interface Flap": "Interface", "Interface Input Errors": "Interface",
          "BGP Instability": "BGP", "BGP Excessive Down Events": "BGP", "CPU Spike": "CPU",
          "SNMP Authentication Failure": "SNMP/Security", "SNMP Multi-Source Probing": "SNMP/Security",
          "Thermal Alarm": "Thermal"}
INCIDENT_GAP = timedelta(minutes=15)    # findings closer than this belong to the same incident


def _hypothesis(fams, findings):
    """Rule-based root-cause hypothesis for a set of event families seen together."""
    iface = next((f["detail"] for f in findings if f["event"] in ("Interface Flap", "Interface Input Errors")), None)
    parts = []
    if_start = min((f["first_seen"] for f in findings if FAMILY[f["event"]] == "Interface"), default=None)
    bgp_start = min((f["first_seen"] for f in findings if FAMILY[f["event"]] == "BGP"), default=None)
    if "Interface" in fams and "BGP" in fams:
        if if_start <= bgp_start:      # cause must come first
            parts.append(f"Link instability on {iface} started before the BGP drops and is the likely trigger - fix the link first.")
        else:
            parts.append(f"BGP drops started before the problems on {iface}, so they may be a separate issue or a side effect.")
    if "CPU" in fams and "BGP" in fams:
        parts.append("BGP drops coincide with CPU spikes: possible control-plane overload (route churn or heavy polling).")
    if "CPU" in fams and "SNMP/Security" in fams:
        parts.append("SNMP authentication failures during CPU spikes: aggressive polling or an SNMP scan may be loading the CPU.")
    if "Thermal" in fams and "CPU" in fams:
        parts.append("Thermal alarm together with CPU spikes: check cooling; the device may be throttling.")
    if "Interface" in fams and "CPU" in fams and "BGP" not in fams:
        parts.append(f"Interface problems on {iface} coincide with CPU spikes: link flaps cause routing reconvergence load.")
    return " ".join(parts) or "Several unrelated symptoms in the same window - review the timeline manually."


def correlate_incidents(findings):
    """Cluster findings per device (gap <= 15 min). Clusters with >= 2 event families become incidents."""
    incidents = []
    by_dev = defaultdict(list)
    for f in findings:
        if f["event"] in FAMILY:
            by_dev[f["device"]].append(f)
    for device, fs in by_dev.items():
        fs.sort(key=lambda f: f["first_seen"])
        clusters, current, end = [], [], None
        for f in fs:
            if current and f["first_seen"] - end > INCIDENT_GAP:
                clusters.append(current)
                current, end = [], None
            current.append(f)
            end = f["last_seen"] if end is None else max(end, f["last_seen"])
        if current:
            clusters.append(current)
        for c in clusters:
            fams = sorted({FAMILY[f["event"]] for f in c})
            if len(fams) < 2:
                continue
            risk = max((f["risk"] for f in c), key=lambda r: RISK_ORDER[r])
            incidents.append({
                "device": device, "start": min(f["first_seen"] for f in c), "end": max(f["last_seen"] for f in c),
                "families": ", ".join(fams), "risk": risk, "hypothesis": _hypothesis(set(fams), c),
                "timeline": " | ".join(f"{_fmt(f['first_seen'])[11:]} {f['event']} ({f['detail']})" for f in c)})
    incidents.sort(key=lambda i: (-RISK_ORDER[i["risk"]], i["start"]))
    return incidents
