#!/usr/bin/env python3
"""Advanced Network Log Analyzer (Task 1).

Reads router syslog files, normalizes events, detects operational risks, stores
everything in SQLite and writes CSV reports.  The console output can be filtered
by date, device, severity, category and risk level.

Examples
    python analyzer.py                                    # parse logs/, write output/, print a summary
    python analyzer.py --device R1 --category BGP         # filtered console view
    python analyzer.py --date 2025-10-20 --risk High Critical --view risks
    python analyzer.py --charts                           # also write PNG charts (needs matplotlib)
    python analyzer.py --interactive                      # simple text menu
"""
import argparse
import csv
import sqlite3
import sys
from collections import Counter
from pathlib import Path

import log_engine as le

BASE_DIR = Path(__file__).resolve().parent
EVENT_COLUMNS = ["id", "timestamp", "device", "severity", "category", "event_type", "interface",
                 "bgp_neighbor", "source_ip", "threshold", "sensor", "duration_seconds",
                 "risk_level", "message", "source_file"]
RISK_COLUMNS = ["Device", "Event", "Event_Detail", "Count", "First_Seen", "Last_Seen",
                "Risk_Level", "Recommendation", "Reason"]
CATEGORY_ALIASES = {"snmp": "SNMP/Security", "security": "SNMP/Security", "snmp/security": "SNMP/Security"}


# ----------------------------------------------------------------------------
# Output writers
# ----------------------------------------------------------------------------
def _cell(value):
    if hasattr(value, "strftime"):
        return value.strftime(le.TS_FORMAT)
    return "" if value is None else value


def write_events_csv(events, path):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow([c.capitalize() if c != "id" else "ID" for c in EVENT_COLUMNS])
        for ev in events:
            writer.writerow([_cell(ev.get(c)) for c in EVENT_COLUMNS])


def risk_row_values(row):
    return [row["device"], row["event"], row["event_detail"], row["count"], _cell(row["first_seen"]),
            _cell(row["last_seen"]), row["risk_level"], row["recommendation"], row["reason"]]


def write_risk_csv(rows, path):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(RISK_COLUMNS)
        for row in rows:
            writer.writerow(risk_row_values(row))


def write_database(events, rows, path):
    """(Re)create network_events.db with `events` and `risk_summary` tables."""
    with sqlite3.connect(path) as con:
        con.executescript("""
            DROP TABLE IF EXISTS events;
            DROP TABLE IF EXISTS risk_summary;
            CREATE TABLE events (
                id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, device TEXT NOT NULL,
                severity TEXT, category TEXT, event_type TEXT, interface TEXT, bgp_neighbor TEXT,
                source_ip TEXT, threshold REAL, sensor TEXT, duration_seconds INTEGER,
                risk_level TEXT, message TEXT, source_file TEXT);
            CREATE TABLE risk_summary (
                id INTEGER PRIMARY KEY AUTOINCREMENT, device TEXT, event TEXT, event_detail TEXT,
                count INTEGER, first_seen TEXT, last_seen TEXT, risk_level TEXT,
                recommendation TEXT, reason TEXT);
            CREATE INDEX idx_events_device ON events(device);
            CREATE INDEX idx_events_category ON events(category);
            CREATE INDEX idx_events_time ON events(timestamp);
        """)
        con.executemany(
            f"INSERT INTO events ({','.join(EVENT_COLUMNS)}) VALUES ({','.join('?' * len(EVENT_COLUMNS))})",
            [[_cell(ev.get(c)) for c in EVENT_COLUMNS] for ev in events])
        con.executemany(
            "INSERT INTO risk_summary (device,event,event_detail,count,first_seen,last_seen,risk_level,"
            "recommendation,reason) VALUES (?,?,?,?,?,?,?,?,?)",
            [[r["device"], r["event"], r["event_detail"], r["count"], _cell(r["first_seen"]),
              _cell(r["last_seen"]), r["risk_level"], r["recommendation"], r["reason"]] for r in rows])


def write_incidents_csv(incidents, path):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["Device", "Start", "End", "Event_Families", "Risk_Level", "Probable_Cause", "Timeline"])
        for i in incidents:
            w.writerow([i["device"], _cell(i["start"]), _cell(i["end"]), i["families"], i["risk"], i["hypothesis"], i["timeline"]])


def show_incidents(incidents):
    print(f"\n=== Correlated incidents ({len(incidents)}) ===")
    for i in incidents:
        print(f"[{i['risk']}] {i['device']}  {_cell(i['start'])} -> {_cell(i['end'])}  ({i['families']})")
        print(f"    Probable cause: {i['hypothesis']}")
        print(f"    Timeline: {i['timeline']}")


def write_charts(events, rows, out_dir):
    """Optional bonus: top devices by event count + risk level distribution."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib is not installed - skipping charts (pip install matplotlib).")
        return []
    paths = []
    counts = Counter(e["device"] for e in events).most_common(10)
    fig, ax = plt.subplots(figsize=(7, 4))
    ax.bar([d for d, _ in counts], [c for _, c in counts], color="#2b6cb0")
    ax.set_title("Top devices by event count")
    ax.set_xlabel("Device")
    ax.set_ylabel("Events")
    for i, (_, c) in enumerate(counts):
        ax.text(i, c, str(c), ha="center", va="bottom")
    p = Path(out_dir) / "top_devices.png"
    fig.tight_layout()
    fig.savefig(p, dpi=120)
    plt.close(fig)
    paths.append(p)

    levels = ["Low", "Medium", "High", "Critical"]
    dist = Counter(r["risk_level"] for r in rows)
    colors = ["#38a169", "#d69e2e", "#dd6b20", "#c53030"]
    fig, ax = plt.subplots(figsize=(7, 4))
    ax.bar(levels, [dist.get(l, 0) for l in levels], color=colors)
    ax.set_title("Risk level distribution (risk_report rows)")
    ax.set_xlabel("Risk level")
    ax.set_ylabel("Findings")
    for i, l in enumerate(levels):
        ax.text(i, dist.get(l, 0), str(dist.get(l, 0)), ha="center", va="bottom")
    p = Path(out_dir) / "risk_distribution.png"
    fig.tight_layout()
    fig.savefig(p, dpi=120)
    plt.close(fig)
    paths.append(p)
    return paths


# ----------------------------------------------------------------------------
# Filtering and console display
# ----------------------------------------------------------------------------
def _norm_set(values, transform=str.lower):
    return {transform(v) for v in values} if values else None


def normalize_category(value):
    low = value.lower()
    if low in CATEGORY_ALIASES:
        return CATEGORY_ALIASES[low]
    for cat in le.CATEGORIES:
        if cat.lower() == low:
            return cat
    raise ValueError(f"Unknown category '{value}'. Choose from: {', '.join(le.CATEGORIES)}")


def make_filters(date=None, device=None, severity=None, category=None, risk=None):
    """Build a normalized filter dict. Each value is a set (or None = no filter)."""
    return {
        "date": set(date) if date else None,
        "device": _norm_set(device),
        "severity": _norm_set(severity, str.upper),
        "category": {normalize_category(c) for c in category} if category else None,
        "risk": {r.capitalize() for r in risk} if risk else None,
    }


def filter_events(events, f):
    out = []
    for e in events:
        if f["date"] and e["timestamp"].strftime("%Y-%m-%d") not in f["date"]:
            continue
        if f["device"] and e["device"].lower() not in f["device"]:
            continue
        if f["severity"] and e["severity"] not in f["severity"]:
            continue
        if f["category"] and e["category"] not in f["category"]:
            continue
        if f["risk"] and e["risk_level"] not in f["risk"]:
            continue
        out.append(e)
    return out


def filter_risks(rows, f, events):
    """Risk rows have no severity/category column, so filter them by device/date/risk and by the
    category implied by the event name (looked up from the matching raw events)."""
    event_to_cat = {"Interface Flap": "Interface", "Interface Input Errors": "Interface",
                    "BGP Instability": "BGP", "BGP Excessive Down Events": "BGP", "CPU Spike": "CPU",
                    "SNMP Authentication Failure": "SNMP/Security", "SNMP Multi-Source Probing": "SNMP/Security",
                    "Thermal Alarm": "Thermal"}
    out = []
    for r in rows:
        if f["device"] and r["device"].lower() not in f["device"]:
            continue
        if f["risk"] and r["risk_level"] not in f["risk"]:
            continue
        if f["category"] and event_to_cat.get(r["event"], "Other") not in f["category"]:
            continue
        if f["date"]:
            days = {r["first_seen"].strftime("%Y-%m-%d"), r["last_seen"].strftime("%Y-%m-%d")}
            if not days & f["date"] and not any(r["first_seen"].strftime("%Y-%m-%d") <= d <= r["last_seen"].strftime("%Y-%m-%d") for d in f["date"]):
                continue
        out.append(r)
    return out


def print_table(headers, rows, max_widths=None):
    max_widths = max_widths or {}
    cells = [[str(c) for c in row] for row in rows]
    widths = [len(h) for h in headers]
    for row in cells:
        for i, c in enumerate(row):
            widths[i] = max(widths[i], min(len(c), max_widths.get(headers[i], 60)))
    def fmt(row):
        return "  ".join((c if len(c) <= widths[i] else c[:widths[i] - 1] + "…").ljust(widths[i])
                         for i, c in enumerate(row))
    print(fmt(headers))
    print("  ".join("-" * w for w in widths))
    for row in cells:
        print(fmt(row))


def show_events(events, limit):
    print(f"\n=== Events ({len(events)} match) ===")
    shown = events[:limit] if limit else events
    print_table(["Time", "Dev", "Sev", "Category", "Interface", "BGP_Neighbor", "Src_IP", "Thr", "Risk", "Message"],
                [[_cell(e["timestamp"]), e["device"], e["severity"], e["category"], e["interface"] or "",
                  e["bgp_neighbor"] or "", e["source_ip"] or "", "" if e["threshold"] is None else f"{e['threshold']:g}",
                  e["risk_level"], e["message"]] for e in shown], {"Message": 48})
    if limit and len(events) > limit:
        print(f"... {len(events) - limit} more (raise --limit or use 0 for all)")


def show_risks(rows, limit):
    print(f"\n=== Risk report ({len(rows)} match) ===")
    shown = rows[:limit] if limit else rows
    print_table(["Risk", "Device", "Event", "Event_Detail", "Count", "First_Seen", "Last_Seen"],
                [[r["risk_level"], r["device"], r["event"], r["event_detail"], r["count"],
                  _cell(r["first_seen"]), _cell(r["last_seen"])] for r in shown], {"Event_Detail": 34})
    if limit and len(rows) > limit:
        print(f"... {len(rows) - limit} more (raise --limit or use 0 for all)")


def print_summary(events, rows, skipped):
    print("=== Parsing summary ===")
    print(f"Events parsed : {len(events)}   Unparsable lines skipped: {len(skipped)}")
    print("By category   : " + ", ".join(f"{c}={n}" for c, n in Counter(e["category"] for e in events).most_common()))
    print("By device     : " + ", ".join(f"{d}={n}" for d, n in sorted(Counter(e["device"] for e in events).items())))
    dist = Counter(r["risk_level"] for r in rows)
    print("Risk findings : " + ", ".join(f"{l}={dist.get(l, 0)}" for l in ("Critical", "High", "Medium", "Low")))
    thermal = [e for e in events if e["event_type"] == "temp_exceeded" and e["duration_seconds"] is not None]
    if thermal:
        avg = sum(e["duration_seconds"] for e in thermal) / len(thermal)
        print(f"Thermal alarms: {len(thermal)} recovered, average recovery {avg:.0f}s")


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------
def interactive_menu(events, rows):
    f = make_filters()
    prompts = {"1": ("date", "Dates YYYY-MM-DD (space separated)"), "2": ("device", "Devices (e.g. R1 R3)"),
               "3": ("severity", "Severities (INFO WARNING ERROR)"),
               "4": ("category", "Categories (Interface BGP CPU Thermal SNMP Other)"),
               "5": ("risk", "Risk levels (Low Medium High Critical)")}
    while True:
        active = {k: sorted(v) for k, v in f.items() if v}
        print(f"\n--- Menu --- active filters: {active or 'none'}")
        print("1 date  2 device  3 severity  4 category  5 risk | 6 show events  7 show risk report  8 clear filters  q quit")
        choice = input("> ").strip().lower()
        if choice == "q":
            return
        if choice in prompts:
            key, text = prompts[choice]
            values = input(f"{text}: ").split()
            args = {k: None for k in f}
            args.update({k: sorted(v) for k, v in f.items() if v})
            args[key] = values or None
            try:
                f = make_filters(**args)
            except ValueError as exc:
                print(exc)
        elif choice == "6":
            show_events(filter_events(events, f), 40)
        elif choice == "7":
            show_risks(filter_risks(rows, f, events), 40)
        elif choice == "8":
            f = make_filters()


def build_parser():
    p = argparse.ArgumentParser(description="Advanced Network Log Analyzer", formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog=__doc__.split("Examples", 1)[1] if "Examples" in __doc__ else "")
    p.add_argument("--logs", default=str(BASE_DIR / "logs"), help="folder with log files (default: ./logs)")
    p.add_argument("--output", default=str(BASE_DIR / "output"), help="folder for CSV/DB/chart output (default: ./output)")
    p.add_argument("--pattern", nargs="+", default=["*.log", "*.txt"], help="file patterns to read (default: *.log *.txt)")
    p.add_argument("--date", nargs="+", metavar="YYYY-MM-DD", help="filter: one or more dates")
    p.add_argument("--device", nargs="+", help="filter: device names, e.g. R1 R3")
    p.add_argument("--severity", nargs="+", help="filter: INFO WARNING ERROR ...")
    p.add_argument("--category", nargs="+", help="filter: Interface BGP CPU Thermal SNMP/Security Other")
    p.add_argument("--risk", nargs="+", help="filter: Low Medium High Critical")
    p.add_argument("--view", choices=["events", "risks", "both", "none"], default="risks",
                   help="what to print after the summary (default: risks)")
    p.add_argument("--limit", type=int, default=40, help="max rows printed per table, 0 = all (default 40)")
    p.add_argument("--export-filtered", action="store_true",
                   help="also write events_filtered.csv / risk_report_filtered.csv for the active filters")
    p.add_argument("--incidents", action="store_true", help="print correlated incidents (events of one device close in time)")
    p.add_argument("--charts", action="store_true", help="bonus: write matplotlib PNG charts")
    p.add_argument("--interactive", action="store_true", help="open the filter menu after processing")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    logs_dir, out_dir = Path(args.logs), Path(args.output)
    if not logs_dir.is_dir():
        sys.exit(f"ERROR: logs folder not found: {logs_dir}")
    files = le.find_log_files(logs_dir, args.pattern)
    if not files:
        sys.exit(f"ERROR: no files matching {args.pattern} in {logs_dir}")
    try:
        filters = make_filters(args.date, args.device, args.severity, args.category, args.risk)
    except ValueError as exc:
        sys.exit(f"ERROR: {exc}")

    print(f"Reading {len(files)} file(s) from {logs_dir}: " + ", ".join(p.name for p in files))
    events, skipped = le.parse_files(files)
    for src, lineno, text in skipped[:5]:
        print(f"WARNING: skipped unparsable line {src}:{lineno}: {text}")
    if not events:
        sys.exit("ERROR: no valid log lines found.")
    findings, rows = le.analyze(events)
    incidents = le.correlate_incidents(findings)

    out_dir.mkdir(parents=True, exist_ok=True)
    write_events_csv(events, out_dir / "events.csv")
    write_risk_csv(rows, out_dir / "risk_report.csv")
    write_incidents_csv(incidents, out_dir / "incidents.csv")
    write_database(events, rows, out_dir / "network_events.db")
    print(f"Wrote {out_dir / 'events.csv'}, {out_dir / 'risk_report.csv'}, {out_dir / 'network_events.db'}")
    if args.charts:
        for p in write_charts(events, rows, out_dir):
            print(f"Wrote {p}")

    print()
    print_summary(events, rows, skipped)
    active = {k: sorted(v) for k, v in filters.items() if v}
    if active:
        print(f"\nActive filters: {active}")
    f_events, f_rows = filter_events(events, filters), filter_risks(rows, filters, events)
    if args.view in ("events", "both"):
        show_events(f_events, args.limit)
    if args.view in ("risks", "both"):
        show_risks(f_rows, args.limit)
    if args.incidents:
        show_incidents(incidents)
    if args.export_filtered:
        write_events_csv(f_events, out_dir / "events_filtered.csv")
        write_risk_csv(f_rows, out_dir / "risk_report_filtered.csv")
        print(f"\nWrote filtered exports to {out_dir}")
    if args.interactive:
        interactive_menu(events, rows)


if __name__ == "__main__":
    main()
