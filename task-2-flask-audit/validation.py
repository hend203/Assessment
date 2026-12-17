"""Network design validation rules.

run_validations(con) wipes and recomputes the validation_results table from whatever
is currently stored in the database. Statuses: PASS, WARN, FAIL.
"""
import ipaddress
import re
from collections import defaultdict
from datetime import datetime


def _load(con):
    devices = {r["id"]: dict(r) for r in con.execute("SELECT * FROM devices ORDER BY hostname")}
    for d in devices.values():
        d["interfaces"] = [dict(r) for r in con.execute("SELECT * FROM interfaces WHERE device_id=? ORDER BY id", (d["id"],))]
        d["neighbors"] = [dict(r) for r in con.execute("SELECT * FROM bgp_neighbors WHERE device_id=?", (d["id"],))]
        d["acl_rules"] = [dict(r) for r in con.execute("SELECT * FROM acl_rules WHERE device_id=?", (d["id"],))]
    return devices


def _net(iface):
    if not iface["ip"] or iface["prefixlen"] is None:
        return None
    return ipaddress.ip_network(f"{iface['ip']}/{iface['prefixlen']}", strict=False)


def check_loopback(devices, add):
    for d in devices.values():
        lo = next((i for i in d["interfaces"] if i["name"].lower() in ("loopback0", "lo0")), None)
        if lo is None:
            add(d, "Loopback0", "FAIL", "Loopback0 is missing.")
        elif lo["shutdown"]:
            add(d, "Loopback0", "FAIL", f"{lo['name']} exists but is administratively shut down.")
        elif not lo["ip"]:
            add(d, "Loopback0", "FAIL", f"{lo['name']} has no IP address.")
        else:
            add(d, "Loopback0", "PASS", f"{lo['name']} is present with {lo['ip']}/{lo['prefixlen']}.")


def check_duplicate_ips(devices, add):
    owners = defaultdict(list)
    for d in devices.values():
        for i in d["interfaces"]:
            if i["ip"] and not i["shutdown"]:
                owners[i["ip"]].append((d, i))
    flagged = set()
    for ip, items in owners.items():
        hosts = {d["id"] for d, _ in items}
        if len(hosts) > 1:
            for d, i in items:
                others = ", ".join(sorted({o["hostname"] for o, _ in items if o["id"] != d["id"]}))
                add(d, "Duplicate IP", "FAIL", f"{i['name']} uses {ip}, which is also configured on {others}.")
                flagged.add(d["id"])
    for d in devices.values():
        if d["id"] not in flagged:
            add(d, "Duplicate IP", "PASS", "No IP address is shared with another device.")


def check_subnet_overlap(devices, add):
    entries = []   # (device, iface, network)
    for d in devices.values():
        for i in d["interfaces"]:
            n = _net(i)
            if n is not None and n.prefixlen < 32 and not i["shutdown"]:
                entries.append((d, i, n))
    problems = defaultdict(list)   # device id -> messages
    by_net = defaultdict(list)
    for d, i, n in entries:
        by_net[n].append((d, i))
    # identical subnet: legitimate only as a documented 2-device link
    for n, members in by_net.items():
        hosts = {d["id"] for d, _ in members}
        if len(hosts) >= 3:
            names = ", ".join(sorted(d["hostname"] for d, _ in members))
            for d, i in members:
                problems[d["id"]].append(f"{i['name']} {n} is shared by {len(hosts)} devices ({names}).")
        elif len(hosts) == 2:
            (d1, i1), (d2, i2) = [next(m for m in members if m[0]["id"] == h) for h in sorted(hosts)]
            def documented(a_if, other):
                return re.search(rf"\blinks?\s+to\s+{re.escape(other['hostname'])}\b", a_if["description"] or "", re.I)
            if not (documented(i1, d2) or documented(i2, d1)):
                for d, i, o in ((d1, i1, d2), (d2, i2, d1)):
                    problems[d["id"]].append(
                        f"{i['name']} {n} overlaps {o['hostname']} but neither interface is documented as a link to the other.")
    # partially overlapping subnets with different masks
    nets = list(by_net)
    for a in range(len(nets)):
        for b in range(a + 1, len(nets)):
            if nets[a].overlaps(nets[b]):
                for n, other in ((nets[a], nets[b]), (nets[b], nets[a])):
                    for d, i in by_net[n]:
                        problems[d["id"]].append(f"{i['name']} {n} overlaps {other} on another interface.")
    for d in devices.values():
        if problems[d["id"]]:
            for msg in dict.fromkeys(problems[d["id"]]):
                add(d, "Subnet Overlap", "FAIL", msg)
        else:
            add(d, "Subnet Overlap", "PASS", "No subnet overlaps with other devices.")


def check_ospf_areas(devices, add):
    by_subnet = defaultdict(list)
    for d in devices.values():
        for i in d["interfaces"]:
            n = _net(i)
            if n is not None and i["ospf_area"] is not None and not i["is_loopback"]:
                by_subnet[n].append((d, i))
    bad = defaultdict(list)
    for n, members in by_subnet.items():
        areas = {i["ospf_area"] for _, i in members}
        if len(members) > 1 and len(areas) > 1:
            detail = ", ".join(f"{d['hostname']}=area {i['ospf_area']}" for d, i in members)
            for d, _ in members:
                bad[d["id"]].append(f"Subnet {n} is in different OSPF areas ({detail}).")
    for d in devices.values():
        if not d["ospf_enabled"]:
            continue
        if bad[d["id"]]:
            for msg in dict.fromkeys(bad[d["id"]]):
                add(d, "OSPF Area Consistency", "FAIL", msg)
        else:
            add(d, "OSPF Area Consistency", "PASS", f"OSPF areas consistent with neighbours (areas: {d['ospf_areas'] or '-'}).")


def check_router_ids(devices, add):
    owners = defaultdict(list)
    for d in devices.values():
        for proto, rid in (("OSPF", d["ospf_router_id"]), ("BGP", d["bgp_router_id"])):
            if rid:
                owners[rid].append((d, proto))
    flagged = set()
    for rid, items in owners.items():
        if len({d["id"] for d, _ in items}) > 1:
            for d, proto in items:
                others = ", ".join(sorted({o["hostname"] for o, _ in items if o["id"] != d["id"]}))
                add(d, "Router-ID", "FAIL", f"{proto} router-id {rid} is also used by {others}.")
                flagged.add(d["id"])
    for d in devices.values():
        if d["id"] in flagged:
            continue
        ips = {i["ip"] for i in d["interfaces"] if i["ip"]}
        for proto, rid in (("OSPF", d["ospf_router_id"]), ("BGP", d["bgp_router_id"])):
            if rid and rid not in ips:
                add(d, "Router-ID", "WARN", f"{proto} router-id {rid} is not configured on any interface of this device.")
                flagged.add(d["id"])
        if d["id"] not in flagged and (d["ospf_router_id"] or d["bgp_router_id"]):
            add(d, "Router-ID", "PASS", "Router-ID is unique and matches an interface address.")


def check_bgp(devices, add):
    by_loopback = defaultdict(list)
    for d in devices.values():
        for i in d["interfaces"]:
            if i["is_loopback"] and i["ip"]:
                by_loopback[i["ip"]].append(d)
    for d in devices.values():
        if not d["bgp_enabled"]:
            continue
        issues = []
        if not d["bgp_asn"]:
            issues.append(("WARN", "Local AS number is not declared in this configuration."))
        for nb in d["neighbors"]:
            peers = by_loopback.get(nb["neighbor_ip"], [])
            if not peers:
                issues.append(("WARN", f"Neighbor {nb['neighbor_ip']} does not match any uploaded device."))
                continue
            for p in peers:
                if not p["bgp_enabled"]:
                    issues.append(("FAIL", f"Neighbor {nb['neighbor_ip']} ({p['hostname']}) has no BGP configured."))
                elif p["bgp_asn"] and nb["remote_as"] and p["bgp_asn"] != nb["remote_as"]:
                    issues.append(("FAIL", f"Neighbor {nb['neighbor_ip']} is configured as AS {nb['remote_as']} "
                                           f"but {p['hostname']} runs AS {p['bgp_asn']}."))
        if issues:
            for status, msg in issues:
                add(d, "BGP Consistency", status, msg)
        else:
            add(d, "BGP Consistency", "PASS", f"AS {d['bgp_asn']}: all {len(d['neighbors'])} neighbor(s) match known devices.")


ANY_ANY = re.compile(r"permit\s+ip\s+any\s+any|permit\s+ip\s+source\s+any\s+destination\s+any|permit\s+ip\s+any\s*$", re.I)


def check_acl_any(devices, add):
    for d in devices.values():
        if not d["acl_rules"]:
            add(d, "ACL Review", "WARN", "No ACL / security filter is configured.")
            continue
        loose = [r for r in d["acl_rules"] if r["action"] == "permit" and ANY_ANY.search(r["rule_text"] or "")]
        if loose:
            names = ", ".join(sorted({r["acl_name"] for r in loose}))
            add(d, "ACL Review", "WARN", f"ACL {names} contains a 'permit any any' rule.")
        else:
            add(d, "ACL Review", "PASS", f"{len({r['acl_name'] for r in d['acl_rules']})} ACL(s), no permit-any-any rule.")


def check_log_risks(con, devices, add, add_unlinked):
    names = {d["hostname"].lower(): d for d in devices.values()}
    rows = con.execute("SELECT device_name, risk_level, COUNT(*) c FROM log_risks "
                       "WHERE risk_level IN ('High','Critical') GROUP BY device_name, risk_level").fetchall()
    per = defaultdict(dict)
    for r in rows:
        per[r["device_name"].lower()][r["risk_level"]] = r["c"]
    has_logs = {r["n"].lower() for r in con.execute("SELECT DISTINCT device_name n FROM log_events")}
    for d in devices.values():
        counts = per.get(d["hostname"].lower(), {})
        if counts.get("Critical"):
            add(d, "High-Risk Logs", "FAIL", f"{counts['Critical']} Critical and {counts.get('High', 0)} High log finding(s).")
        elif counts.get("High"):
            add(d, "High-Risk Logs", "WARN", f"{counts['High']} High-risk log finding(s).")
        elif d["hostname"].lower() in has_logs:
            add(d, "High-Risk Logs", "PASS", "No High/Critical log findings.")
        else:
            add(d, "High-Risk Logs", "PASS", "No log events uploaded for this device.")
    for n in sorted(has_logs - set(names)):
        add_unlinked(n, "Log Device Link", "WARN", f"Log device '{n}' has no matching uploaded configuration.")


def run_validations(con):
    devices = _load(con)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    rows = []

    def add(device, check, status, message):
        rows.append((device["id"], device["hostname"], check, status, message, now))

    def add_unlinked(hostname, check, status, message):
        rows.append((None, hostname, check, status, message, now))

    check_loopback(devices, add)
    check_duplicate_ips(devices, add)
    check_subnet_overlap(devices, add)
    check_ospf_areas(devices, add)
    check_router_ids(devices, add)
    check_bgp(devices, add)
    check_acl_any(devices, add)
    check_log_risks(con, devices, add, add_unlinked)
    con.execute("DELETE FROM validation_results")
    con.executemany("INSERT INTO validation_results (device_id, hostname, check_name, status, message, created_at) "
                    "VALUES (?,?,?,?,?,?)", rows)
    return len(rows)
