"""Read-only tools the agent can call. Every tool takes the sqlite connection first and returns JSON-serialisable data.

TOOLS is the single source of truth: it feeds the LLM tool schemas (schemas.py), the argument validation (safety.py)
and the offline agent. No tool writes to the database or touches a device.
"""
import ai_assistant
from validation import ANY_ANY

RISKS = ["Low", "Medium", "High", "Critical"]
RISK_RANK = {r: i for i, r in enumerate(RISKS, start=1)}
MAX_ROWS = 60


class ToolError(Exception):
    """Raised for bad arguments; the message is returned to the agent so it can correct itself."""


def _device(db, hostname):
    row = db.execute("SELECT * FROM devices WHERE lower(hostname)=lower(?)", (hostname,)).fetchone()
    if row is None:
        known = [r["hostname"] for r in db.execute("SELECT hostname FROM devices ORDER BY hostname")]
        raise ToolError(f"Unknown device '{hostname}'. Known devices: {', '.join(known) or 'none (no data uploaded)'}")
    return row


def _clip(rows):
    return {"count": len(rows), "truncated": len(rows) > MAX_ROWS, "items": rows[:MAX_ROWS]}


def list_devices(db):
    rows = db.execute("""
        SELECT d.hostname, d.vendor, d.loopback0_ip, d.ospf_areas, d.bgp_asn, d.ospf_enabled, d.bgp_enabled,
          (SELECT COUNT(*) FROM interfaces i WHERE i.device_id=d.id) AS interfaces,
          (SELECT COUNT(*) FROM validation_results v WHERE v.device_id=d.id AND v.status='FAIL') AS fails,
          (SELECT COUNT(*) FROM validation_results v WHERE v.device_id=d.id AND v.status='WARN') AS warns
        FROM devices d ORDER BY d.hostname""").fetchall()
    return _clip([dict(r) for r in rows])


def get_validation_failures(db, status="FAIL", check=None, hostname=None):
    sql, args = "SELECT hostname, check_name, status, message FROM validation_results WHERE 1=1", []
    if status != "ALL":
        sql += " AND status=?"
        args.append(status)
    else:
        sql += " AND status!='PASS'"
    if check:
        sql += " AND check_name=?"
        args.append(check)
    if hostname:
        sql += " AND lower(hostname)=lower(?)"
        args.append(_device(db, hostname)["hostname"])
    sql += " ORDER BY hostname, check_name"
    return _clip([dict(r) for r in db.execute(sql, args)])


def get_device_summary(db, hostname):
    d = _device(db, hostname)
    q = lambda sql: [dict(r) for r in db.execute(sql, (d["id"],))]  # noqa: E731
    return {"hostname": d["hostname"], "vendor": d["vendor"], "loopback0": d["loopback0_ip"],
            "ospf": {"enabled": bool(d["ospf_enabled"]), "router_id": d["ospf_router_id"], "areas": d["ospf_areas"]},
            "bgp": {"enabled": bool(d["bgp_enabled"]), "asn": d["bgp_asn"], "router_id": d["bgp_router_id"],
                    "neighbors": q("SELECT neighbor_ip, remote_as FROM bgp_neighbors WHERE device_id=?")},
            "interfaces": q("SELECT name, ip, prefixlen, ospf_area, shutdown, description FROM interfaces WHERE device_id=? ORDER BY id"),
            "open_findings": q("SELECT check_name, status, message FROM validation_results WHERE device_id=? AND status!='PASS'")}


def check_acls(db, hostname=None):
    devices = [_device(db, hostname)] if hostname else db.execute("SELECT * FROM devices ORDER BY hostname").fetchall()
    out = []
    for d in devices:
        rules = [dict(r) for r in db.execute("SELECT acl_name, action, rule_text FROM acl_rules WHERE device_id=?", (d["id"],))]
        risky = [r for r in rules if r["action"] == "permit" and ANY_ANY.search(r["rule_text"] or "")]
        out.append({"hostname": d["hostname"], "acl_count": len({r["acl_name"] for r in rules}), "rule_count": len(rules),
                    "has_acl": bool(rules), "permit_any_any_rules": risky})
    return _clip(out)


def find_duplicate_ips(db):
    dup_ips = db.execute("""
        SELECT i.ip, GROUP_CONCAT(d.hostname || ':' || i.name, ', ') AS used_by, COUNT(DISTINCT d.id) AS devices
        FROM interfaces i JOIN devices d ON d.id=i.device_id
        WHERE i.ip IS NOT NULL AND i.shutdown=0 GROUP BY i.ip HAVING COUNT(DISTINCT d.id) > 1""").fetchall()
    rids = db.execute("""
        SELECT rid, GROUP_CONCAT(hostname, ', ') AS used_by FROM (
            SELECT ospf_router_id AS rid, hostname FROM devices WHERE ospf_router_id IS NOT NULL
            UNION SELECT bgp_router_id, hostname FROM devices WHERE bgp_router_id IS NOT NULL)
        GROUP BY rid HAVING COUNT(DISTINCT hostname) > 1""").fetchall()
    return {"duplicate_ips": [dict(r) for r in dup_ips], "duplicate_router_ids": [dict(r) for r in rids]}


def get_log_findings(db, hostname=None, min_risk="Medium"):
    sql, args = "SELECT device_name, event, event_detail, count, first_seen, last_seen, risk_level, reason, recommendation FROM log_risks WHERE 1=1", []
    if hostname:
        sql += " AND lower(device_name)=lower(?)"
        args.append(hostname)
    rows = [dict(r) for r in db.execute(sql, args)]
    rows = [r for r in rows if RISK_RANK[r["risk_level"]] >= RISK_RANK[min_risk]]
    rows.sort(key=lambda r: (-RISK_RANK[r["risk_level"]], r["device_name"]))
    return _clip(rows)


def get_incidents(db, hostname=None):
    sql, args = "SELECT device_name, start_time, end_time, families, risk_level, hypothesis FROM incidents", []
    if hostname:
        sql += " WHERE lower(device_name)=lower(?)"
        args.append(hostname)
    rows = [dict(r) for r in db.execute(sql, args)]
    rows.sort(key=lambda r: (-RISK_RANK[r["risk_level"]], r["start_time"]))
    return _clip(rows)


def suggest_fixes(db, hostname):
    d = _device(db, hostname)
    ctx = ai_assistant.build_context(db, d["hostname"])
    dev = ctx["devices"][0]
    fixes = []
    for v in ctx["validations"]:
        fix = ai_assistant.suggest_fix(dev, v)
        if fix:
            fixes.append({"check": v["check_name"], "status": v["status"], "finding": v["message"], "suggested_fix": fix})
    return _clip(fixes)


# name -> (function, description, parameter spec).  Parameter spec: {"type", "enum"?, "description"}
HOSTNAME = {"type": "string", "description": "Device hostname, e.g. R1"}
TOOLS = {
    "list_devices": (list_devices, "List all devices with vendor, loopback, OSPF/BGP info and counts of failed/warning validation checks.", {}, []),
    "get_validation_failures": (get_validation_failures,
        "Design-validation results (loopback, duplicate IP, subnet overlap, OSPF area, router-id, BGP, ACL, log risk). Filter by status, check name or device.",
        {"status": {"type": "string", "enum": ["FAIL", "WARN", "ALL"], "description": "Default FAIL; ALL = FAIL and WARN"},
         "check": {"type": "string", "description": "Exact check name, e.g. 'Subnet Overlap'"}, "hostname": HOSTNAME}, []),
    "get_device_summary": (get_device_summary, "Full summary of one device: interfaces, OSPF, BGP neighbors and its open findings.", {"hostname": HOSTNAME}, ["hostname"]),
    "check_acls": (check_acls, "Review ACLs / security filters; reports devices without ACLs and 'permit any any' rules. All devices when hostname is omitted.", {"hostname": HOSTNAME}, []),
    "find_duplicate_ips": (find_duplicate_ips, "Find IP addresses and router-ids that are configured on more than one device.", {}, []),
    "get_log_findings": (get_log_findings, "Risk findings detected in syslog (flaps, BGP instability, CPU spikes, SNMP auth failures, thermal) at or above min_risk.",
        {"hostname": HOSTNAME, "min_risk": {"type": "string", "enum": RISKS, "description": "Default Medium"}}, []),
    "get_incidents": (get_incidents, "Correlated log incidents (several symptoms on one device close in time) with a probable cause.", {"hostname": HOSTNAME}, []),
    "suggest_fixes": (suggest_fixes, "Vendor-specific suggested CLI fixes for one device's open findings (text only; nothing is applied).", {"hostname": HOSTNAME}, ["hostname"]),
}


def describe_result(name, result):
    """One-line human summary of a tool result for the trace."""
    if "error" in result:
        return f"error: {result['error']}"
    data = result["result"]
    if "count" not in data and name not in ("find_duplicate_ips", "get_device_summary"):
        return "result truncated"
    if name == "find_duplicate_ips":
        return f"{len(data['duplicate_ips'])} duplicate IP(s), {len(data['duplicate_router_ids'])} duplicate router-id(s)"
    if name == "get_device_summary":
        return f"{data['hostname']}: {len(data['interfaces'])} interfaces, {len(data['open_findings'])} open finding(s)"
    if name == "check_acls":
        risky = sum(len(i["permit_any_any_rules"]) for i in data["items"])
        return f"{data['count']} device(s) reviewed, {risky} permit-any-any rule(s), {sum(1 for i in data['items'] if not i['has_acl'])} without ACL"
    return f"{data['count']} item(s)" + (f" (showing {data['shown']})" if data.get("truncated") else "")