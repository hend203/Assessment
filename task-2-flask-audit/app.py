"""Network Audit Platform (Task 2) - Flask application.

Upload device configs + syslog files, validate network design rules, and review the findings in a dashboard.
Configuration comes from environment variables / .env (see .env.example).
"""
import csv
import hmac
import io
import json
import logging
import os
import secrets
import sqlite3
from datetime import datetime
from pathlib import Path

from flask import (Flask, Response, abort, flash, g, redirect, render_template, request, session,
                   url_for)

try:  # python-dotenv is optional: plain environment variables work too
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:  # pragma: no cover
    pass

import log_engine as le
from config_parser import parse_config
import ai_assistant
from agent.agent import run_agent
from agent.safety import MAX_GOAL_CHARS
from mdrender import render_markdown
from validation import run_validations

BASE_DIR = Path(__file__).resolve().parent
ALLOWED_EXTENSIONS = {".txt", ".cfg", ".conf", ".log"}
STATUSES = ("PASS", "WARN", "FAIL")
RISKS = ("Low", "Medium", "High", "Critical")

log = logging.getLogger("audit")


# ----------------------------------------------------------------------------
# App factory + database helpers
# ----------------------------------------------------------------------------
def create_app(test_config=None):
    app = Flask(__name__)
    secret = os.getenv("SECRET_KEY")
    if not secret:
        secret = secrets.token_hex(32)
        log.warning("SECRET_KEY is not set - using a random key; sessions reset on every restart.")
    db_path = Path(os.getenv("DATABASE_PATH", "instance/audit.db"))
    app.config.update(
        SECRET_KEY=secret,
        DATABASE=str(db_path if db_path.is_absolute() else BASE_DIR / db_path),
        MAX_CONTENT_LENGTH=int(float(os.getenv("UPLOAD_MAX_MB", "10")) * 1024 * 1024),
        ADMIN_USERNAME=os.getenv("ADMIN_USERNAME", ""),
        ADMIN_PASSWORD=os.getenv("ADMIN_PASSWORD", ""),
        SAMPLE_DIR=str(BASE_DIR / "sample_data"),
        AGENT_MAX_STEPS=int(os.getenv("AGENT_MAX_STEPS", "8")),
        AI_PROVIDER=os.getenv("AI_PROVIDER", "").strip().lower(),
        GROQ_API_KEY=os.getenv("GROQ_API_KEY", "").strip(),
        GROQ_MODEL=os.getenv("GROQ_MODEL", "openai/gpt-oss-120b"),
        GROQ_BASE_URL=os.getenv("GROQ_BASE_URL", "https://api.groq.com/openai/v1"),
        GROQ_REASONING_EFFORT=os.getenv("GROQ_REASONING_EFFORT", "low").strip(),
        XAI_API_KEY=os.getenv("XAI_API_KEY", "").strip(),
        XAI_MODEL=os.getenv("XAI_MODEL", "grok-4"),
        XAI_BASE_URL=os.getenv("XAI_BASE_URL", "https://api.x.ai/v1"),
        XAI_REASONING_EFFORT="",
        ANTHROPIC_API_KEY=os.getenv("ANTHROPIC_API_KEY", "").strip(),
        ANTHROPIC_MODEL=os.getenv("ANTHROPIC_MODEL", "claude-sonnet-5-5"),
        AI_TIMEOUT_SECONDS=float(os.getenv("AI_TIMEOUT_SECONDS", "60")),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    if test_config:
        app.config.update(test_config)
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(app.config["DATABASE"]) as con:
        con.executescript((BASE_DIR / "schema.sql").read_text(encoding="utf-8"))

    @app.teardown_appcontext
    def close_db(_exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    app.jinja_env.filters["md"] = render_markdown
    register_hooks(app)
    register_routes(app)
    return app


def get_db():
    if "db" not in g:
        from flask import current_app
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


# ----------------------------------------------------------------------------
# Ingestion
# ----------------------------------------------------------------------------
def ingest_config(con, filename, text):
    cfg = parse_config(text, filename)
    hostname = cfg["hostname"]
    if not hostname or (not cfg["interfaces"] and not cfg["acls"]):
        raise ValueError("no hostname/interfaces found - is this a device configuration?")
    con.execute("DELETE FROM devices WHERE lower(hostname)=lower(?)", (hostname,))
    ospf, bgp, lo = cfg["ospf"], cfg["bgp"], cfg["loopback0"]
    cur = con.execute(
        "INSERT INTO devices (hostname, vendor, source_file, loopback0_present, loopback0_ip, ospf_enabled, "
        "ospf_router_id, ospf_areas, bgp_enabled, bgp_asn, bgp_router_id, uploaded_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (hostname, cfg["vendor"], filename, int(lo["present"]), lo["ip"], int(ospf["enabled"]), ospf["router_id"],
         ",".join(ospf["areas"]), int(bgp["enabled"]), bgp["asn"], bgp["router_id"],
         datetime.now().strftime(le.TS_FORMAT)))
    did = cur.lastrowid
    import ipaddress
    for i in cfg["interfaces"]:
        subnet = None
        if i["ip"] and i["prefixlen"] is not None:
            subnet = str(ipaddress.ip_network(f"{i['ip']}/{i['prefixlen']}", strict=False))
        con.execute("INSERT INTO interfaces (device_id,name,ip,prefixlen,subnet,description,shutdown,is_loopback,ospf_area) "
                    "VALUES (?,?,?,?,?,?,?,?,?)",
                    (did, i["name"], i["ip"], i["prefixlen"], subnet, i["description"], int(i["shutdown"]),
                     int(i["is_loopback"]), i["ospf_area"]))
    if ospf["enabled"]:
        con.execute("INSERT INTO routing_protocols (device_id,protocol,process_or_as,router_id,areas) VALUES (?,?,?,?,?)",
                    (did, "OSPF", ospf["process"], ospf["router_id"], ",".join(ospf["areas"])))
        con.executemany("INSERT INTO ospf_networks (device_id,network,wildcard,area) VALUES (?,?,?,?)",
                        [(did, n["network"], n["wildcard"], n["area"]) for n in ospf["networks"]])
    if bgp["enabled"]:
        con.execute("INSERT INTO routing_protocols (device_id,protocol,process_or_as,router_id,areas) VALUES (?,?,?,?,?)",
                    (did, "BGP", bgp["asn"], bgp["router_id"], None))
        con.executemany("INSERT INTO bgp_neighbors (device_id,neighbor_ip,remote_as) VALUES (?,?,?)",
                        [(did, n["ip"], n["remote_as"]) for n in bgp["neighbors"]])
    for acl in cfg["acls"]:
        for rule in acl["rules"] or [{"action": None, "text": ""}]:
            con.execute("INSERT INTO acl_rules (device_id,acl_name,kind,action,rule_text) VALUES (?,?,?,?,?)",
                        (did, acl["name"], acl["kind"], rule["action"], rule["text"]))
    return hostname


def ingest_log(con, filename, text):
    events, skipped = le.parse_text(text, filename)
    con.execute("DELETE FROM log_events WHERE source_file=?", (filename,))
    con.executemany(
        "INSERT INTO log_events (device_name,timestamp,severity,category,event_type,interface,bgp_neighbor,source_ip,"
        "threshold,sensor,message,source_file) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        [(e["device"], e["timestamp"].strftime(le.TS_FORMAT), e["severity"], e["category"], e["event_type"],
          e["interface"], e["bgp_neighbor"], e["source_ip"], e["threshold"], e["sensor"], e["message"], filename)
         for e in events])
    return len(events), len(skipped)


def refresh_analysis(con):
    """Re-link events to devices, re-run the log detectors over ALL stored events, re-run validations."""
    con.execute("UPDATE log_events SET device_id = (SELECT id FROM devices WHERE lower(hostname)=lower(device_name))")
    rows = con.execute("SELECT * FROM log_events ORDER BY timestamp, id").fetchall()
    events = []
    for r in rows:
        e = dict(r)
        e["timestamp"] = datetime.strptime(e["timestamp"], le.TS_FORMAT)
        e["device"] = e["device_name"]
        e["risk_level"], e["duration_seconds"] = "None", None
        events.append(e)
    findings, summary = le.analyze(events)
    incidents = le.correlate_incidents(findings)
    con.executemany("UPDATE log_events SET risk_level=?, duration_seconds=? WHERE id=?",
                    [(e["risk_level"], e["duration_seconds"], e["id"]) for e in events])
    ids = {r["hostname"].lower(): r["id"] for r in con.execute("SELECT id, hostname FROM devices")}
    con.execute("DELETE FROM incidents")
    con.executemany("INSERT INTO incidents (device_name,start_time,end_time,families,risk_level,hypothesis,timeline) VALUES (?,?,?,?,?,?,?)",
                    [(i["device"], i["start"].strftime(le.TS_FORMAT), i["end"].strftime(le.TS_FORMAT), i["families"],
                      i["risk"], i["hypothesis"], i["timeline"]) for i in incidents])
    con.execute("DELETE FROM log_risks")
    con.executemany(
        "INSERT INTO log_risks (device_id,device_name,event,event_detail,count,first_seen,last_seen,risk_level,"
        "recommendation,reason) VALUES (?,?,?,?,?,?,?,?,?,?)",
        [(ids.get(s["device"].lower()), s["device"], s["event"], s["event_detail"], s["count"],
          s["first_seen"].strftime(le.TS_FORMAT), s["last_seen"].strftime(le.TS_FORMAT), s["risk_level"],
          s["recommendation"], s["reason"]) for s in summary])
    run_validations(con)


def process_files(con, files):
    """files: iterable of (kind, filename, text). Returns a list of (category, message) for flash()."""
    messages = []
    for kind, filename, text in files:
        try:
            if kind == "config":
                host = ingest_config(con, filename, text)
                messages.append(("success", f"Config {filename}: device {host} imported."))
            else:
                n, skipped = ingest_log(con, filename, text)
                if n == 0:
                    messages.append(("warning", f"Log {filename}: no valid log lines found."))
                else:
                    extra = f" ({skipped} unparsable line(s) skipped)" if skipped else ""
                    messages.append(("success", f"Log {filename}: {n} events imported{extra}."))
        except Exception as exc:  # one bad file must not abort the whole upload
            log.exception("failed to import %s", filename)
            messages.append(("danger", f"{filename}: could not be imported ({exc})."))
    refresh_analysis(con)
    con.commit()
    return messages


def read_upload(storage):
    name = Path(storage.filename or "").name
    if not name:
        return None
    if Path(name).suffix.lower() not in ALLOWED_EXTENSIONS:
        raise ValueError(f"{name}: unsupported file type (allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))})")
    return name, storage.read().decode("utf-8", errors="replace")


# ----------------------------------------------------------------------------
# Export helpers
# ----------------------------------------------------------------------------
EXPORTS = {
    "validations": ("Validations", "SELECT hostname AS Hostname, check_name AS Check_Name, status AS Status, message AS Message, "
                                   "created_at AS Created_At FROM validation_results ORDER BY CASE status WHEN 'FAIL' THEN 0 WHEN 'WARN' THEN 1 ELSE 2 END, hostname, check_name"),
    "devices": ("Devices", "SELECT hostname AS Hostname, vendor AS Vendor, loopback0_present AS Loopback0, loopback0_ip AS Loopback0_IP, "
                           "ospf_enabled AS OSPF, ospf_areas AS OSPF_Areas, bgp_enabled AS BGP, bgp_asn AS BGP_AS, source_file AS Source_File FROM devices ORDER BY hostname"),
    "interfaces": ("Interfaces", "SELECT d.hostname AS Hostname, i.name AS Interface, i.ip AS IP, i.prefixlen AS Prefix, i.subnet AS Subnet, "
                                 "i.ospf_area AS OSPF_Area, i.description AS Description FROM interfaces i JOIN devices d ON d.id=i.device_id ORDER BY d.hostname, i.id"),
    "acls": ("ACL Rules", "SELECT d.hostname AS Hostname, a.acl_name AS ACL, a.action AS Action, a.rule_text AS Rule FROM acl_rules a JOIN devices d ON d.id=a.device_id ORDER BY d.hostname, a.id"),
    "risks": ("Log Risks", "SELECT device_name AS Device, event AS Event, event_detail AS Event_Detail, count AS Count, first_seen AS First_Seen, "
                           "last_seen AS Last_Seen, risk_level AS Risk_Level, recommendation AS Recommendation, reason AS Reason FROM log_risks "
                           "ORDER BY CASE risk_level WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END, device_name"),
    "incidents": ("Incidents", "SELECT device_name AS Device, start_time AS Start, end_time AS End, families AS Event_Families, risk_level AS Risk_Level, "
                               "hypothesis AS Probable_Cause, timeline AS Timeline FROM incidents ORDER BY CASE risk_level WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END, start_time"),
    "events": ("Log Events", "SELECT timestamp AS Timestamp, device_name AS Device, severity AS Severity, category AS Category, interface AS Interface, "
                             "bgp_neighbor AS BGP_Neighbor, source_ip AS Source_IP, threshold AS Threshold, risk_level AS Risk_Level, message AS Message "
                             "FROM log_events ORDER BY timestamp, id"),
}


def safe_cell(value):
    """Neutralise spreadsheet formula injection for text that came from uploaded files."""
    if isinstance(value, str) and value and (value[0] in "=+@\t\r" or (value[0] == "-" and not value[1:2].isdigit())):
        return "'" + value
    return value


def query_table(db, key):
    title, sql = EXPORTS[key]
    cur = db.execute(sql)
    headers = [c[0] for c in cur.description]
    return title, headers, [[safe_cell(v) for v in row] for row in cur.fetchall()]


# ----------------------------------------------------------------------------
# Hooks (CSRF + optional login) and routes
# ----------------------------------------------------------------------------
def register_hooks(app):
    @app.before_request
    def guard():
        if request.endpoint == "static":
            return
        if request.method == "POST":
            sent = request.form.get("csrf_token", "")
            if not sent or not hmac.compare_digest(sent, session.get("csrf", "")):
                abort(400, "Invalid or missing CSRF token. Reload the page and try again.")
        if auth_enabled(app) and request.endpoint not in ("login",) and not session.get("user"):
            return redirect(url_for("login"))

    @app.context_processor
    def inject():
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(16)
        return {"csrf_token": session["csrf"], "auth_enabled": auth_enabled(app), "current_user": session.get("user")}

    @app.errorhandler(413)
    def too_large(_e):
        flash(f"Upload too large (limit {app.config['MAX_CONTENT_LENGTH'] // (1024 * 1024)} MB).", "danger")
        return redirect(url_for("upload"))

    @app.errorhandler(400)
    def bad_request(e):
        return render_template("error.html", code=400, message=getattr(e, "description", "Bad request")), 400

    @app.errorhandler(404)
    def not_found(e):
        return render_template("error.html", code=404, message=getattr(e, "description", "Not found")), 404


def auth_enabled(app):
    return bool(app.config["ADMIN_USERNAME"] and app.config["ADMIN_PASSWORD"])


def register_routes(app):
    @app.route("/")
    def index():
        return redirect(url_for("dashboard"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if not auth_enabled(app):
            return redirect(url_for("dashboard"))
        if request.method == "POST":
            ok_user = hmac.compare_digest(request.form.get("username", ""), app.config["ADMIN_USERNAME"])
            ok_pass = hmac.compare_digest(request.form.get("password", ""), app.config["ADMIN_PASSWORD"])
            if ok_user and ok_pass:
                session.clear()
                session["user"] = app.config["ADMIN_USERNAME"]
                return redirect(url_for("dashboard"))
            flash("Invalid username or password.", "danger")
        return render_template("login.html")

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/upload", methods=["GET", "POST"])
    def upload():
        if request.method == "GET":
            return render_template("upload.html")
        files, problems = [], []
        for field, kind in (("configs", "config"), ("logs", "log")):
            for storage in request.files.getlist(field):
                try:
                    item = read_upload(storage)
                except ValueError as exc:
                    problems.append(str(exc))
                    continue
                if item:
                    files.append((kind, item[0], item[1]))
        for p in problems:
            flash(p, "danger")
        if not files and not problems:
            flash("Choose at least one configuration or log file.", "warning")
            return redirect(url_for("upload"))
        for cat, msg in process_files(get_db(), files):
            flash(msg, cat)
        return redirect(url_for("dashboard"))

    @app.post("/load-samples")
    def load_samples():
        root, files = Path(app.config["SAMPLE_DIR"]), []
        for kind, sub in (("config", "configs"), ("log", "logs")):
            for p in sorted((root / sub).glob("*.*")):
                if p.suffix.lower() in ALLOWED_EXTENSIONS:
                    files.append((kind, p.name, p.read_text(encoding="utf-8", errors="replace")))
        if not files:
            flash("No sample files found.", "warning")
        else:
            flash(f"Loaded {len(files)} sample files.", "info")
            for cat, msg in process_files(get_db(), files):
                flash(msg, cat)
        return redirect(url_for("dashboard"))

    @app.post("/reset")
    def reset():
        db = get_db()
        for table in ("validation_results", "log_risks", "log_events", "acl_rules", "bgp_neighbors",
                      "ospf_networks", "incidents", "agent_runs", "routing_protocols", "interfaces", "devices"):
            db.execute(f"DELETE FROM {table}")
        db.commit()
        flash("All data cleared.", "info")
        return redirect(url_for("dashboard"))

    @app.route("/dashboard")
    def dashboard():
        db = get_db()
        host = request.args.get("hostname", "").strip()
        proto = request.args.get("protocol", "").upper()
        status = request.args.get("status", "").upper()
        risk = request.args.get("risk", "").capitalize()
        proto = proto if proto in ("OSPF", "BGP", "NONE") else ""
        status = status if status in STATUSES else ""
        risk = risk if risk in RISKS else ""

        dev_where, dev_args = ["1=1"], []
        if host:
            dev_where.append("hostname LIKE ?")
            dev_args.append(f"%{host}%")
        if proto == "OSPF":
            dev_where.append("ospf_enabled=1")
        elif proto == "BGP":
            dev_where.append("bgp_enabled=1")
        elif proto == "NONE":
            dev_where.append("ospf_enabled=0 AND bgp_enabled=0")
        dwhere = " AND ".join(dev_where)
        devices = db.execute(f"SELECT d.*, (SELECT COUNT(*) FROM interfaces i WHERE i.device_id=d.id) AS iface_count "
                             f"FROM devices d WHERE {dwhere} ORDER BY hostname", dev_args).fetchall()

        val_where, val_args = [f"(v.device_id IN (SELECT id FROM devices WHERE {dwhere}) OR (v.device_id IS NULL AND ? = 1))"], list(dev_args)
        val_args.append(0 if proto else 1)
        if host:
            val_where.append("v.hostname LIKE ?")
            val_args.append(f"%{host}%")
        if status:
            val_where.append("v.status=?")
            val_args.append(status)
        vwhere = " AND ".join(val_where)
        validations = db.execute(
            f"SELECT v.* FROM validation_results v WHERE {vwhere} "
            "ORDER BY CASE v.status WHEN 'FAIL' THEN 0 WHEN 'WARN' THEN 1 ELSE 2 END, v.hostname, v.check_name", val_args).fetchall()
        matrix = {}
        for v in validations:
            matrix.setdefault(v["check_name"], {"PASS": 0, "WARN": 0, "FAIL": 0})[v["status"]] += 1

        levels = (risk,) if risk else ("High", "Critical")
        ev_where, ev_args = [f"risk_level IN ({','.join('?' * len(levels))})"], list(levels)
        if host:
            ev_where.append("device_name LIKE ?")
            ev_args.append(f"%{host}%")
        events = db.execute(f"SELECT * FROM log_events WHERE {' AND '.join(ev_where)} ORDER BY timestamp DESC, id DESC LIMIT 15", ev_args).fetchall()
        risks = db.execute("SELECT risk_level, COUNT(*) c FROM log_risks GROUP BY risk_level").fetchall()
        inc_sql, inc_args = "SELECT * FROM incidents", []
        if host:
            inc_sql, inc_args = inc_sql + " WHERE device_name LIKE ?", [f"%{host}%"]
        incidents = db.execute(inc_sql + " ORDER BY CASE risk_level WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END, start_time LIMIT 8", inc_args).fetchall()

        counts = {
            "devices": len(devices), "interfaces": sum(d["iface_count"] for d in devices),
            "fail": sum(1 for v in validations if v["status"] == "FAIL"),
            "warn": sum(1 for v in validations if v["status"] == "WARN"),
            "high_risk": sum(r["c"] for r in risks if r["risk_level"] in ("High", "Critical")),
        }
        proto_chart = [("OSPF routers", sum(1 for d in devices if d["ospf_enabled"])),
                       ("BGP routers", sum(1 for d in devices if d["bgp_enabled"]))]
        iface_chart = [(d["hostname"], d["iface_count"]) for d in devices]
        return render_template("dashboard.html", devices=devices, validations=validations, matrix=matrix, events=events, incidents=incidents,
                               counts=counts, proto_chart=proto_chart, iface_chart=iface_chart,
                               f={"hostname": host, "protocol": proto, "status": status, "risk": risk},
                               statuses=STATUSES, risks=RISKS)

    @app.route("/device/<hostname>")
    def device(hostname):
        db = get_db()
        dev = db.execute("SELECT * FROM devices WHERE lower(hostname)=lower(?)", (hostname,)).fetchone()
        if dev is None:
            abort(404, f"Device '{hostname}' not found.")
        q = lambda sql, *a: db.execute(sql, a).fetchall()  # noqa: E731
        return render_template(
            "device.html", dev=dev,
            interfaces=q("SELECT * FROM interfaces WHERE device_id=? ORDER BY id", dev["id"]),
            networks=q("SELECT * FROM ospf_networks WHERE device_id=?", dev["id"]),
            neighbors=q("SELECT * FROM bgp_neighbors WHERE device_id=?", dev["id"]),
            acls=q("SELECT * FROM acl_rules WHERE device_id=? ORDER BY id", dev["id"]),
            validations=q("SELECT * FROM validation_results WHERE device_id=? ORDER BY CASE status WHEN 'FAIL' THEN 0 WHEN 'WARN' THEN 1 ELSE 2 END, check_name", dev["id"]),
            risks=q("SELECT * FROM log_risks WHERE lower(device_name)=lower(?) ORDER BY CASE risk_level WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END", dev["hostname"]),
            events=q("SELECT * FROM log_events WHERE lower(device_name)=lower(?) ORDER BY timestamp DESC, id DESC LIMIT 50", dev["hostname"]))

    @app.route("/assistant", methods=["GET", "POST"])
    def assistant():
        db = get_db()
        hosts = [r["hostname"] for r in db.execute("SELECT hostname FROM devices ORDER BY hostname")]
        result, scope = None, ""
        if request.method == "POST":
            scope = request.form.get("scope", "")
            if scope and scope not in hosts:
                flash("Unknown device.", "danger")
                scope = ""
            elif not hosts:
                flash("Upload configs or load the sample data first.", "warning")
            else:
                result = ai_assistant.generate_report(db, scope or None, app.config)
        return render_template("assistant.html", hosts=hosts, scope=scope, result=result,
                               engine=ai_assistant.PROVIDER_NAMES[ai_assistant.resolve_provider(app.config)])

    def _agent_view(run, runs):
        return render_template("agent.html", run=run, runs=runs, max_goal=MAX_GOAL_CHARS,
                               engine=ai_assistant.PROVIDER_NAMES[ai_assistant.resolve_provider(app.config)])

    @app.route("/agent", methods=["GET", "POST"])
    def agent():
        db = get_db()
        run = None
        if request.method == "POST":
            goal = " ".join(request.form.get("goal", "").split())
            if not goal:
                flash("Describe the goal for the agent first.", "warning")
            elif db.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0:
                flash("Upload configs or load the sample data first.", "warning")
            else:
                run = run_agent(db, goal, app.config)
                cur = db.execute("INSERT INTO agent_runs (created_at,goal,mode,provider,steps_json,report,notice,duration_ms) VALUES (?,?,?,?,?,?,?,?)",
                                 (datetime.now().strftime(le.TS_FORMAT), run["goal"], run["mode"], run["provider"],
                                  json.dumps(run["steps"]), run["report"], run["notice"], run["duration_ms"]))
                db.commit()
                run["id"] = cur.lastrowid
        runs = db.execute("SELECT id, created_at, goal, mode FROM agent_runs ORDER BY id DESC LIMIT 8").fetchall()
        return _agent_view(run, runs)

    @app.get("/agent/run/<int:run_id>")
    def agent_run(run_id):
        db = get_db()
        row = db.execute("SELECT * FROM agent_runs WHERE id=?", (run_id,)).fetchone()
        if row is None:
            abort(404, "Agent run not found.")
        run = dict(row, steps=json.loads(row["steps_json"]))
        runs = db.execute("SELECT id, created_at, goal, mode FROM agent_runs ORDER BY id DESC LIMIT 8").fetchall()
        return _agent_view(run, runs)

    @app.route("/export")
    def export():
        db = get_db()
        fmt = request.args.get("format", "csv").lower()
        table = request.args.get("table", "validations").lower()
        stamp = datetime.now().strftime("%Y%m%d")
        if fmt == "xlsx":
            from openpyxl import Workbook
            wb = Workbook()
            wb.remove(wb.active)
            for key in EXPORTS:
                title, headers, rows = query_table(db, key)
                ws = wb.create_sheet(title)
                ws.append(headers)
                for row in rows:
                    ws.append(row)
                ws.freeze_panes = "A2"
                for col in ws.columns:
                    ws.column_dimensions[col[0].column_letter].width = min(60, max(len(str(c.value or "")) for c in col) + 2)
            buf = io.BytesIO()
            wb.save(buf)
            return Response(buf.getvalue(), mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                            headers={"Content-Disposition": f"attachment; filename=network_audit_{stamp}.xlsx"})
        if fmt != "csv" or table not in EXPORTS:
            abort(400, f"Unknown export. format: csv|xlsx; table: {', '.join(EXPORTS)}")
        _, headers, rows = query_table(db, table)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(headers)
        writer.writerows(rows)
        return Response(buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": f"attachment; filename=network_audit_{table}_{stamp}.csv"})


app = create_app()

if __name__ == "__main__":
    app.run(host=os.getenv("HOST", "127.0.0.1"), port=int(os.getenv("PORT", "5000")),
            debug=os.getenv("FLASK_DEBUG", "0") == "1")