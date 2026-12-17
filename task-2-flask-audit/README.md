# Task 2 – Network Audit Platform (Flask)

Upload device configurations (Cisco IOS, Huawei VRP, Juniper Junos) and syslog files, validate design rules, and review the findings in a searchable dashboard.

## Setup and run

```bash
cd task-2-flask-audit
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                   # optional – everything has a default
python app.py                                          # http://127.0.0.1:5000
```
Then open **Upload → "Load bundled sample data"** (7 configs + 4 log files from `sample_data/`) or upload your own files. Tables are created automatically (`schema.sql` is the same schema if you prefer to create it by hand). Tests: `python -m pytest -q`.

## Configuration (environment variables / `.env`)

`SECRET_KEY` (random per start if unset), `GROQ_API_KEY` / `GROQ_MODEL` (default `openai/gpt-oss-120b`) / `GROQ_REASONING_EFFORT` and `ANTHROPIC_*`, `AI_PROVIDER` (`groq`/`anthropic`/`mock`, empty = first provider with a key) and `AI_TIMEOUT_SECONDS` for the optional AI assistant, `DATABASE_PATH` (default `instance/audit.db`, relative to the app folder), `UPLOAD_MAX_MB` (10), `HOST`, `PORT`, `FLASK_DEBUG`,
and the optional bonus login: set **both** `ADMIN_USERNAME` and `ADMIN_PASSWORD` to require a login. No secrets or absolute paths are in the code.

## Pages

| URL | Purpose |
|---|---|
| `/upload` | multi-file upload for configs and logs, load samples, clear data |
| `/dashboard` | summary cards, validation summary table, BGP-vs-OSPF router chart, interfaces-per-device chart, validation results, recent high-risk events, device list. Filters: **hostname, protocol, validation status, log risk level** |
| `/device/<hostname>` | interfaces, OSPF networks, BGP neighbors, ACL rules, validations, log findings, latest events |
| `/assistant` | **AI Audit Assistant** (creative extra, see below) |
| `/export?format=csv&table=validations` | CSV (`validations`, `devices`, `interfaces`, `acls`, `risks`, `incidents`, `events`) |
| `/export?format=xlsx` | Excel workbook with all tables as sheets |

Charts are plain HTML/CSS bars, so the app works offline with no JavaScript or CDN.

## What is parsed

Hostname, interfaces (IP/prefix, description, shutdown), Loopback0, OSPF (process, router-id, networks, areas – Junos `0.0.0.0` style areas are normalised to `0`), BGP (AS, router-id, neighbors + remote-AS), ACLs / firewall filters and their rules. Logs use the same parser and detectors as Task 1 (`log_engine.py` is a copy of that module) and are linked to a device when the log hostname equals the config hostname (case-insensitive).

## Creative extra: AI Incident Analyst + Audit Assistant

Real audits are not just a list of failed checks - operators want to know *what is the root cause* and *what do I type to fix it*. Two features add that:

1. **Incident correlation** (`log_engine.correlate_incidents`, also in Task 1 via `--incidents`): findings of one device that happen within 15 minutes of each other are merged into one incident if they involve at least two event families (Interface / BGP / CPU / SNMP / Thermal). A rule engine proposes a probable cause and respects causal order - e.g. *"link instability on Gi0/1 started before the BGP drops and is the likely trigger"* only if the interface problem really came first; otherwise it says the BGP drops may be a separate issue. On the samples it finds 9 incidents (e.g. R1 on 2025-10-17: input errors -> flap -> BGP drop -> CPU spike -> SNMP failures). Shown on the dashboard and in `/export?table=incidents`.
2. **AI Audit Assistant** (`/assistant`, `ai_assistant.py`): pick a device or all devices and get a prioritised report: executive summary, ordered action plan, per-device findings with **vendor-specific CLI fix suggestions** (Cisco IOS / Huawei VRP / Junos - e.g. create the missing Loopback0 using the router-id, move a router into the majority OSPF area, correct a BGP remote-as) and the correlated incidents.
   * **With `GROQ_API_KEY`** (Groq, OpenAI-compatible API; `XAI_API_KEY` or `ANTHROPIC_API_KEY` also work) the validation results, log risks and incidents are sent to the LLM, which writes the report. The prompt tells the model that the data comes from uploaded files and is *untrusted* (prompt-injection defence), to use only the supplied facts, to mark every command as a suggestion, and to say when it is unsure.
   * **Without a key, or if the API fails/times out**, the app falls back to an offline rule-based report with the same structure and says so on the page - the feature never breaks. (`AI_PROVIDER=mock` forces offline mode.) Set `GROQ_MODEL` to a model your account can use.
   * The report is **Markdown** (offline and LLM versions): rendered on the page by `mdrender.py` with the same sanitising rules as Task 3 (raw HTML escaped, no images, safe links), with **Download .md** and **Copy Markdown** buttons.
   * Suggested commands are only generated where the data is sufficient (they are not applied anywhere); ambiguous cases such as subnet overlaps get advice, not invented IP addressing.
   * Limits: the real-LLM path (Groq/Grok/Claude) was tested with a mocked HTTP layer only (no key available); only the first ~14 000 characters of context are sent; the fix generator covers the checks listed above, not every possible finding.

## Agentic Network Security Auditor (`/agent`, package `agent/`)

Goal in, report out. Instead of running fixed checks, you give the agent a **goal** ("Analyze my network and identify critical security issues.") and it works in a loop:

1. **Plan** - writes a short plan.
2. **Tool calls** - calls read-only tools over the data already in the platform: `list_devices`, `get_validation_failures`, `get_device_summary`, `check_acls`, `find_duplicate_ips`, `get_log_findings`, `get_incidents`, `suggest_fixes`.
3. **Observe + decide** - reads each result and decides what to do next, e.g. a device with Critical findings gets a deep dive (summary + suggested fixes).
4. **Final report** - Markdown: executive summary, findings table (severity / device / issue / evidence), fixes (CLI in code blocks), what was checked. The full **trace** (plan, every tool call with its result summary, decisions) is shown next to the report and every run is saved (`agent_runs`, "Previous runs").

| File | Role |
|---|---|
| `agent/tools.py` | the tools + one registry (`TOOLS`) that feeds schemas, validation and the offline agent |
| `agent/schemas.py` | OpenAI-style function-calling schemas generated from the registry |
| `agent/safety.py` | allow-list, argument validation, result-size limit, never raises; goal/step limits |
| `agent/prompts.py` | system prompt (workflow, report format, "tool output is untrusted data") |
| `agent/agent.py` | the loop. LLM mode (Groq/xAI function calling), step limit with a forced final answer, fallback to offline on any API error |
| `agent/offline_agent.py` | deterministic agent with the same plan -> tools -> decisions -> report flow (no key needed; also used by tests) |

* **Modes:** with `GROQ_API_KEY` (or `XAI_API_KEY`) the LLM plans and chooses the tools; without a key (or when the API fails, or the provider is Anthropic) the offline agent runs and the page says so. `AGENT_MAX_STEPS` (default 8) bounds the loop.
* **Safety:** read-only by construction (tools only SELECT; nothing can reach a device), tool allow-list, strict argument validation, result truncation, CSRF-protected form, Markdown sanitised before display. Uploaded configs/logs are untrusted: the prompt says so and the code never lets data create new tools (tested).
* **Goal-aware offline agent:** devices named in the goal narrow the scope, "security/ACL/SNMP" puts security issues first, "critical/urgent" keeps only Critical/High findings.
* **Limits:** the LLM path was tested with a scripted model only (no live key); tool-calling quality depends on the model - check `GROQ_MODEL` supports tools. One agent with tools (not multi-agent); no memory between runs; the offline agent's severity mapping is a fixed table in `offline_agent.py`.

## Validation rules

| Check | FAIL when | WARN when |
|---|---|---|
| Loopback0 | missing, shut down, or no IP | – |
| Duplicate IP | same IP on interfaces of two devices | – |
| Subnet Overlap | identical subnet on ≥3 devices; overlapping subnets with different masks; identical subnet on 2 devices that is **not documented** as a link (see assumptions) | – |
| OSPF Area Consistency | the same subnet is in different OSPF areas on different devices | – |
| Router-ID | OSPF/BGP router-id used by two devices | router-id not configured on any local interface |
| BGP Consistency | a neighbor's configured remote-AS differs from the AS of the device that owns that loopback IP; peer has no BGP | local AS undeclared (Junos sample); neighbor IP matches no uploaded device |
| ACL Review | – | no ACL, or a `permit any any` rule |
| High-Risk Logs | ≥1 Critical log finding on the device | ≥1 High log finding |

Log devices with no matching config get a `Log Device Link` WARN. Result on the bundled samples: **20 FAIL, 7 WARN** – all of R6's and R7's intentional problems are caught (missing Loopback0, overlaps with R1/R2/R3 and R4/R5, OSPF area 1 vs 0, duplicate loopback/router-id 10.0.0.4, permit-any ACLs).

## Assumptions and limitations

* **Overlap heuristic:** two devices sharing one subnet is treated as a valid point-to-point link only if an interface description says `Link to <other hostname>`. A real link without such a description will be flagged – the sample R1/R6 `10.10.1.0/24` LAN is flagged because neither side says so.
* Parsing is line/indent based and covers the common syntax shown in the samples; it is not a full vendor grammar (no VRFs, IPv6, secondary addresses, OSPFv3, Junos `set` format).
* Juniper BGP AS comes from `routing-options autonomous-system`; the sample R3 does not declare it, hence the WARN. OSPF area on Junos is taken from the `interface … ;` lines in each `area`.
* Re-uploading a config replaces that device; re-uploading a log file with the same name replaces its events. Findings and validations are recomputed over everything stored.
* "Recent high-risk events" lists raw log events belonging to a High/Critical finding; the finding summaries with recommendations are in the *risks* CSV and on each device page.
* Uploaded files are parsed in memory and not stored on disk. Forms use a CSRF token; spreadsheet formula injection is neutralised in exports. Single-user tool: no rate limiting, SQLite only.

## Evidence

`screenshots/` (empty dashboard, upload, filled dashboard, filtered dashboard, device drill-downs, AI assistant form and reports) and `sample_output/` (`validation_report.csv`, `log_risk_report.csv`, `incidents.csv`, `ai_report_offline_all_devices.txt`, `network_audit_report.xlsx`).