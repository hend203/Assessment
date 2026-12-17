"""Deterministic agent: same plan -> tool calls -> decisions -> report loop as the LLM agent, driven by rules.
Used when no API key is configured (demo, tests) or as a fallback when the LLM fails."""
import re

from agent.safety import run_tool
from agent.tools import describe_result

SECURITY_WORDS = re.compile(r"secur|acl|vulnerab|attack|snmp|threat|risk", re.I)
TOP_ONLY_WORDS = re.compile(r"critical|severe|urgent|top issue|most important", re.I)
SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]
CHECK_SEVERITY = {"Duplicate IP": "Critical", "Router-ID": "Critical", "Subnet Overlap": "High", "OSPF Area Consistency": "High",
                  "Loopback0": "High", "BGP Consistency": "High", "ACL Review": "High", "Log Device Link": "Low"}
SECURITY_CHECKS = {"ACL Review", "Duplicate IP", "Router-ID", "BGP Consistency"}


class Trace:
    def __init__(self, db):
        self.db, self.steps, self.data = db, [], {}

    def plan(self, text):
        self.steps.append({"kind": "plan", "text": text})

    def decide(self, text):
        self.steps.append({"kind": "decision", "text": text})

    def call(self, name, **args):
        args = {k: v for k, v in args.items() if v}
        res = run_tool(self.db, name, args, max_chars=None)   # our own code: no LLM context limit
        self.steps.append({"kind": "tool", "tool": name, "args": args, "ok": "error" not in res, "summary": describe_result(name, res)})
        self.data[(name, tuple(sorted(args.items())))] = res
        return res.get("result")


def _severity(check, status, message):
    if check == "High-Risk Logs":
        return None                                    # summarised by the log findings themselves
    if status == "WARN":
        return "High" if "permit any any" in message else "Medium"
    return CHECK_SEVERITY.get(check, "Medium")


def run_offline(db, goal):
    t = Trace(db)
    devices_all = (t.call("list_devices") or {"items": []})["items"]
    names = [d["hostname"] for d in devices_all]
    scope = [h for h in names if re.search(rf"\b{re.escape(h)}\b", goal, re.I)] or names
    security = bool(SECURITY_WORDS.search(goal))
    t.steps.insert(0, {"kind": "plan", "text": (
        f"Goal: {goal}\nPlan: 1) inventory the devices, 2) collect failed validations, 3) review ACLs, 4) look for duplicate IPs/router-ids, "
        f"5) review log findings and incidents, 6) decide which devices need a deeper look, 7) write the report."
        + (" Focus: security-relevant issues first." if security else "")
        + (f" Scope: {', '.join(scope)}." if scope != names else ""))})
    if not names:
        t.decide("No devices are stored - nothing to audit. Upload configs first.")
        return {"steps": t.steps, "report": "# Network security audit\n\nNo data available. Upload configurations and logs first."}

    fails, warns, logs, incidents = [], [], [], []
    for h in scope if scope != names else [None]:
        fails += (t.call("get_validation_failures", status="ALL", hostname=h) or {"items": []})["items"]
    acls = [a for h in (scope if scope != names else [None]) for a in (t.call("check_acls", hostname=h) or {"items": []})["items"]]
    dups = t.call("find_duplicate_ips") or {"duplicate_ips": [], "duplicate_router_ids": []}
    for h in scope if scope != names else [None]:
        logs += (t.call("get_log_findings", hostname=h, min_risk="Medium") or {"items": []})["items"]
        incidents += (t.call("get_incidents", hostname=h) or {"items": []})["items"]

    # ---- decision making: which devices deserve a deeper look?
    score = {h: 0 for h in scope}
    for f in fails:
        if f["hostname"] in score and f["status"] == "FAIL":
            score[f["hostname"]] += 1
    for l in logs:
        if l["device_name"] in score and l["risk_level"] in ("High", "Critical"):
            score[l["device_name"]] += 2 if l["risk_level"] == "Critical" else 1
    deep = [h for h, s in sorted(score.items(), key=lambda kv: -kv[1]) if s >= 2][:3]
    if deep:
        t.decide("Deeper investigation needed for: " + ", ".join(f"{h} (risk score {score[h]})" for h in deep)
                 + " - pulling device summaries and suggested fixes.")
    else:
        t.decide("No device crossed the investigation threshold (risk score >= 2); skipping deep dives.")
    fixes = {}
    for h in deep:
        t.call("get_device_summary", hostname=h)
        fixes[h] = (t.call("suggest_fixes", hostname=h) or {"items": []})["items"]
    t.decide("Enough evidence collected - compiling the report.")

    # ---- findings
    findings = []
    for f in fails:
        sev = _severity(f["check_name"], f["status"], f["message"])
        if sev:
            fix = next((x["suggested_fix"] for x in fixes.get(f["hostname"], []) if x["check"] == f["check_name"] and x["finding"] == f["message"]), None)
            findings.append({"severity": sev, "device": f["hostname"], "issue": f["check_name"], "evidence": f["message"], "fix": fix,
                             "security": f["check_name"] in SECURITY_CHECKS})
    for l in logs:
        findings.append({"severity": l["risk_level"], "device": l["device_name"], "issue": f"Log: {l['event']} ({l['event_detail']})",
                         "evidence": f"{l['count']} event(s), {l['first_seen']} to {l['last_seen']}. {l['reason']}", "fix": l["recommendation"],
                         "security": l["event"].startswith("SNMP")})
    for i in incidents:
        if i["risk_level"] in ("High", "Critical"):
            findings.append({"severity": i["risk_level"], "device": i["device_name"], "issue": f"Correlated incident ({i['families']})",
                             "evidence": f"{i['start_time']} to {i['end_time']}. {i['hypothesis']}", "fix": None, "security": False})
    findings.sort(key=lambda f: (SEVERITY_ORDER.index(f["severity"]), 0 if (security and f["security"]) else 1, f["device"]))
    omitted = 0
    if TOP_ONLY_WORDS.search(goal):       # the goal asks for critical issues only -> keep Critical and High
        omitted = sum(1 for f in findings if f["severity"] not in ("Critical", "High"))
        findings = [f for f in findings if f["severity"] in ("Critical", "High")]
        t.decide(f"The goal asks for critical issues: keeping Critical/High findings, leaving out {omitted} Medium/Low.")
    return {"steps": t.steps, "report": _report(goal, names, scope, findings, dups, acls, deep, security, omitted)}


def _cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def _report(goal, names, scope, findings, dups, acls, deep, security, omitted=0):
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY_ORDER}
    out = [f"# Network security audit", "", f"*Goal:* {goal}", "", "## Executive summary", "",
           f"Reviewed **{len(scope)}** device(s) and found **{len(findings)}** issue(s): " +
           ", ".join(f"**{counts[s]}** {s}" for s in SEVERITY_ORDER) + "."]
    if omitted:
        out += ["", f"*{omitted} Medium/Low issue(s) were left out because the goal asks for critical issues - ask for a full audit to see them.*"]
    if dups["duplicate_ips"] or dups["duplicate_router_ids"]:
        out += ["", "> Address conflicts: " + "; ".join(
            [f"IP {d['ip']} on {d['used_by']}" for d in dups["duplicate_ips"]] +
            [f"router-id {d['rid']} on {d['used_by']}" for d in dups["duplicate_router_ids"]])]
    no_acl = [a["hostname"] for a in acls if not a["has_acl"]]
    if no_acl:
        out += ["", f"Devices without any ACL: {', '.join(no_acl)}."]
    out += ["", "## Findings", "", "| # | Severity | Device | Issue | Evidence |", "|---|---|---|---|---|"]
    for n, f in enumerate(findings, 1):
        out.append(f"| {n} | **{f['severity']}** | {f['device']} | {_cell(f['issue'])} | {_cell(f['evidence'])} |")
    if not findings:
        out.append("| - | - | - | No issues found | - |")
    out += ["", "## Recommended fixes", "", "> Suggestions only - review every command before applying it."]
    shown = 0
    for n, f in enumerate(findings, 1):
        if not f["fix"] or f["severity"] == "Low":
            continue
        shown += 1
        prose, _, cmds = f["fix"].partition("\n")
        out += ["", f"**{n}. {f['device']} - {f['issue']}**", "", prose]
        if cmds:
            out += ["", "```", cmds, "```"]
    if not shown:
        out += ["", "No automatic fix suggestions available for these findings."]
    out += ["", "## What I checked", "",
            "- Device inventory, design validations (loopback, duplicate IP, subnet overlap, OSPF areas, router-id, BGP AS, ACLs)",
            "- ACLs for permit-any-any rules, duplicate IPs/router-ids, log risk findings and correlated incidents"]
    if deep:
        out.append(f"- Deep dive (device summary + fixes): {', '.join(deep)}")
    out += ["", "*Read-only analysis of the uploaded files; verify on the devices before changing production.*"]
    return "\n".join(out)