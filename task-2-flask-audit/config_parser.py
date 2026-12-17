"""Multi-vendor configuration parser (Cisco IOS, Huawei VRP, Juniper Junos).

parse_config(text, filename) -> dict with the keys:
    hostname, vendor, interfaces, ospf, bgp, acls, loopback0
Nothing here touches the database, so it is easy to unit-test.
"""
import ipaddress
import re


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def detect_vendor(text):
    if re.search(r"^\s*sysname\s+\S+", text, re.M) or re.search(r"^\s*acl number\s+\d+", text, re.M):
        return "huawei"
    if re.search(r"^\s*host-name\s+\S+;", text, re.M) or re.search(r"^\s*(system|interfaces|protocols)\s*\{", text, re.M):
        return "juniper"
    return "cisco"


def normalize_area(area):
    """'0.0.0.0' -> '0', '0.0.0.1' -> '1', '0' -> '0'."""
    area = str(area).strip()
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", area):
        a, b, c, d = (int(x) for x in area.split("."))
        return str((a << 24) | (b << 16) | (c << 8) | d)
    return area


def is_loopback0(name):
    n = name.lower()
    return n in ("loopback0", "lo0", "lo0.0", "loopback 0")


def _iface(name, ip=None, prefixlen=None, description="", shutdown=False):
    return {"name": name, "ip": ip, "prefixlen": prefixlen, "description": description,
            "shutdown": shutdown, "is_loopback": name.lower().startswith(("loopback", "lo0")),
            "ospf_area": None}


def _ip_mask(ip, mask):
    try:
        prefix = ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
    except ValueError:
        return None
    return ip, prefix


def _empty(vendor):
    return {"hostname": None, "vendor": vendor, "interfaces": [],
            "ospf": {"enabled": False, "process": None, "router_id": None, "networks": [], "areas": []},
            "bgp": {"enabled": False, "asn": None, "router_id": None, "neighbors": []},
            "acls": [], "loopback0": {"present": False, "ip": None, "shutdown": False}}


def _wildcard_covers(ip, network, wildcard):
    """Cisco/Huawei `network A.B.C.D W.W.W.W` matching semantics."""
    ip_i, net_i, wc_i = (int(ipaddress.IPv4Address(x)) for x in (ip, network, wildcard))
    return (ip_i & ~wc_i & 0xFFFFFFFF) == (net_i & ~wc_i & 0xFFFFFFFF)


# --------------------------------------------------------------------------
# Cisco IOS
# --------------------------------------------------------------------------
def parse_cisco(text):
    cfg = _empty("cisco")
    block, current = None, None   # block = ("interface"|"ospf"|"bgp"|"acl", object)
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.strip().startswith("!"):
            if line.strip() == "!":
                block = None
            continue
        indented = line[0] in " \t"
        s = line.strip()
        if not indented:
            block = None
            if m := re.match(r"hostname\s+(\S+)", s):
                cfg["hostname"] = m[1]
            elif m := re.match(r"interface\s+(\S+)", s):
                current = _iface(m[1])
                cfg["interfaces"].append(current)
                block = "interface"
            elif m := re.match(r"router ospf\s+(\d+)", s):
                cfg["ospf"].update(enabled=True, process=m[1])
                block = "ospf"
            elif m := re.match(r"router bgp\s+(\d+)", s):
                cfg["bgp"].update(enabled=True, asn=m[1])
                block = "bgp"
            elif m := re.match(r"access-list\s+(\S+)\s+(permit|deny)\s+(.*)", s):
                acl = next((a for a in cfg["acls"] if a["name"] == f"access-list {m[1]}"), None)
                if acl is None:
                    acl = {"name": f"access-list {m[1]}", "kind": "numbered", "rules": []}
                    cfg["acls"].append(acl)
                acl["rules"].append({"action": m[2], "text": f"{m[2]} {m[3]}"})
            elif m := re.match(r"ip access-list\s+(?:extended|standard)?\s*(\S+)", s):
                current = {"name": m[1], "kind": "named", "rules": []}
                cfg["acls"].append(current)
                block = "acl"
            continue
        # indented lines belong to the current block
        if block == "interface":
            if m := re.match(r"ip address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", s):
                current["ip"], current["prefixlen"] = _ip_mask(m[1], m[2])
            elif m := re.match(r"description\s+(.*)", s):
                current["description"] = m[1]
            elif s == "shutdown":
                current["shutdown"] = True
            elif s == "no shutdown":
                current["shutdown"] = False
        elif block == "ospf":
            if m := re.match(r"router-id\s+(\S+)", s):
                cfg["ospf"]["router_id"] = m[1]
            elif m := re.match(r"network\s+(\S+)\s+(\S+)\s+area\s+(\S+)", s):
                cfg["ospf"]["networks"].append({"network": m[1], "wildcard": m[2], "area": normalize_area(m[3])})
        elif block == "bgp":
            if m := re.match(r"bgp router-id\s+(\S+)", s):
                cfg["bgp"]["router_id"] = m[1]
            elif m := re.match(r"neighbor\s+(\S+)\s+remote-as\s+(\d+)", s):
                cfg["bgp"]["neighbors"].append({"ip": m[1], "remote_as": m[2]})
        elif block == "acl":
            if m := re.match(r"(?:\d+\s+)?(permit|deny)\s+(.*)", s):
                current["rules"].append({"action": m[1], "text": s})
    return cfg


# --------------------------------------------------------------------------
# Huawei VRP
# --------------------------------------------------------------------------
def parse_huawei(text):
    cfg = _empty("huawei")
    block, current, area = None, None, None
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.strip().startswith("#"):
            continue
        indented = line[0] in " \t"
        s = line.strip()
        if s == "return":
            break
        if not indented:
            block, area = None, None
            if m := re.match(r"sysname\s+(\S+)", s):
                cfg["hostname"] = m[1]
            elif m := re.match(r"interface\s+(\S+)", s):
                current = _iface(m[1])
                cfg["interfaces"].append(current)
                block = "interface"
            elif m := re.match(r"ospf\s+(\d+)", s):
                cfg["ospf"].update(enabled=True, process=m[1])
                block = "ospf"
            elif m := re.match(r"bgp\s+(\d+)", s):
                cfg["bgp"].update(enabled=True, asn=m[1])
                block = "bgp"
            elif m := re.match(r"acl\s+(?:number\s+)?(\d+)", s):
                current = {"name": f"acl {m[1]}", "kind": "numbered", "rules": []}
                cfg["acls"].append(current)
                block = "acl"
            elif m := re.match(r"acl name\s+(\S+)", s):
                current = {"name": m[1], "kind": "named", "rules": []}
                cfg["acls"].append(current)
                block = "acl"
            continue
        if block == "interface":
            if m := re.match(r"ip address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+|\d+)", s):
                mask = m[2]
                if mask.isdigit():
                    current["ip"], current["prefixlen"] = m[1], int(mask)
                else:
                    current["ip"], current["prefixlen"] = _ip_mask(m[1], mask)
            elif m := re.match(r"description\s+(.*)", s):
                current["description"] = m[1]
            elif s == "shutdown":
                current["shutdown"] = True
            elif s == "undo shutdown":
                current["shutdown"] = False
        elif block == "ospf":
            if m := re.match(r"router-id\s+(\S+)", s):
                cfg["ospf"]["router_id"] = m[1]
            elif m := re.match(r"area\s+(\S+)", s):
                area = normalize_area(m[1])
            elif (m := re.match(r"network\s+(\S+)\s+(\S+)", s)) and area is not None:
                cfg["ospf"]["networks"].append({"network": m[1], "wildcard": m[2], "area": area})
        elif block == "bgp":
            if m := re.match(r"router-id\s+(\S+)", s):
                cfg["bgp"]["router_id"] = m[1]
            elif m := re.match(r"peer\s+(\S+)\s+as-number\s+(\d+)", s):
                cfg["bgp"]["neighbors"].append({"ip": m[1], "remote_as": m[2]})
        elif block == "acl":
            if m := re.match(r"rule\s+(?:\d+\s+)?(permit|deny)\s+(.*)", s):
                current["rules"].append({"action": m[1], "text": s})
    return cfg


# --------------------------------------------------------------------------
# Juniper Junos (brace syntax)
# --------------------------------------------------------------------------
def _junos_tree(text):
    """Turn Junos brace syntax into nested nodes: {'name', 'children', 'stmts'}."""
    root = {"name": "root", "children": [], "stmts": []}
    stack = [root]
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith(("#", "/*", "*")):
            continue
        if s.endswith("{"):
            node = {"name": s[:-1].strip(), "children": [], "stmts": []}
            stack[-1]["children"].append(node)
            stack.append(node)
        elif s == "}":
            if len(stack) > 1:
                stack.pop()
        else:
            stack[-1]["stmts"].append(s.rstrip(";").strip())
    return root


def _child(node, name):
    return next((c for c in node["children"] if c["name"] == name), None)


def _stmt(node, prefix):
    for s in node["stmts"]:
        if s.startswith(prefix + " "):
            return s[len(prefix) + 1:].strip().strip('"')
    return None


def parse_juniper(text):
    cfg = _empty("juniper")
    root = _junos_tree(text)
    if system := _child(root, "system"):
        cfg["hostname"] = _stmt(system, "host-name")
    ospf_membership = {}   # interface name (without .unit) -> area
    asn = None
    if ro := _child(root, "routing-options"):
        asn = _stmt(ro, "autonomous-system")
    if interfaces := _child(root, "interfaces"):
        for ifnode in interfaces["children"]:
            iface = _iface(ifnode["name"], description=_stmt(ifnode, "description") or "")
            for unit in ifnode["children"]:
                if not unit["name"].startswith("unit"):
                    continue
                fam = _child(unit, "family inet")
                for s in (fam["stmts"] if fam else []):
                    if m := re.match(r"address\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", s):
                        iface["ip"], iface["prefixlen"] = m[1], int(m[2])
                        break
            if iface["name"].lower() == "lo0":
                iface["is_loopback"] = True
            cfg["interfaces"].append(iface)
    if protocols := _child(root, "protocols"):
        if ospf := _child(protocols, "ospf"):
            cfg["ospf"].update(enabled=True, process="default")
            for area_node in ospf["children"]:
                if m := re.match(r"area\s+(\S+)", area_node["name"]):
                    area = normalize_area(m[1])
                    for s in area_node["stmts"]:
                        if mi := re.match(r"interface\s+(\S+)", s):
                            ospf_membership[mi[1].split(".")[0]] = area
            if rid := (_stmt(root, "router-id") or (_stmt(_child(root, "routing-options"), "router-id") if _child(root, "routing-options") else None)):
                cfg["ospf"]["router_id"] = rid
        if bgp := _child(protocols, "bgp"):
            cfg["bgp"].update(enabled=True, asn=asn)
            for group in bgp["children"]:
                group_as = _stmt(group, "peer-as")
                if group_as is None and _stmt(group, "type") == "internal":
                    group_as = asn
                for s in group["stmts"]:
                    if m := re.match(r"neighbor\s+(\S+)", s):
                        cfg["bgp"]["neighbors"].append({"ip": m[1], "remote_as": group_as, "group": group["name"]})
            lo = next((i for i in cfg["interfaces"] if i["name"].lower() == "lo0" and i["ip"]), None)
            cfg["bgp"]["router_id"] = lo["ip"] if lo else None
    for iface in cfg["interfaces"]:
        if iface["name"] in ospf_membership:
            iface["ospf_area"] = ospf_membership[iface["name"]]
    if ospf_membership:
        cfg["ospf"]["networks"] = [{"network": i["ip"], "wildcard": None, "area": ospf_membership[i["name"]]}
                                    for i in cfg["interfaces"] if i["name"] in ospf_membership and i["ip"]]
    if firewall := _child(root, "firewall"):
        for fam in firewall["children"]:
            for flt in fam["children"]:
                if not flt["name"].startswith("filter"):
                    continue
                acl = {"name": flt["name"].split(None, 1)[1], "kind": "firewall-filter", "rules": []}
                for term in flt["children"]:
                    then = _child(term, "then")
                    verdict = ", ".join(then["stmts"]) if then else (_stmt(term, "then") or "")
                    if not verdict:
                        verdict = next((s[5:] for s in term["stmts"] if s.startswith("then ")), "")
                    action = "permit" if verdict.startswith(("accept", "next")) else "deny"
                    acl["rules"].append({"action": action, "text": f"{term['name']}: {verdict}"})
                cfg["acls"].append(acl)
    return cfg


# --------------------------------------------------------------------------
# public entry point
# --------------------------------------------------------------------------
def parse_config(text, filename=""):
    vendor = detect_vendor(text)
    cfg = {"cisco": parse_cisco, "huawei": parse_huawei, "juniper": parse_juniper}[vendor](text)
    if not cfg["hostname"]:
        cfg["hostname"] = re.sub(r"\.(txt|cfg|conf)$", "", filename.rsplit("/", 1)[-1], flags=re.I) or None

    # attach the OSPF area to each interface (Cisco/Huawei network statements use wildcard matching)
    if cfg["ospf"]["enabled"] and cfg["vendor"] != "juniper":
        for iface in cfg["interfaces"]:
            if not iface["ip"]:
                continue
            for net in cfg["ospf"]["networks"]:
                if net["wildcard"] and _wildcard_covers(iface["ip"], net["network"], net["wildcard"]):
                    iface["ospf_area"] = net["area"]
                    break
    cfg["ospf"]["areas"] = sorted({n["area"] for n in cfg["ospf"]["networks"]})
    lo = next((i for i in cfg["interfaces"] if is_loopback0(i["name"])), None)
    cfg["loopback0"] = {"present": lo is not None, "ip": lo["ip"] if lo else None,
                        "shutdown": lo["shutdown"] if lo else False}
    return cfg
