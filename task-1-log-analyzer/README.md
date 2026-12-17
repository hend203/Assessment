# Task 1 – Advanced Network Log Analyzer

Parses router syslog files, classifies events, detects operational risks, stores everything in SQLite and writes CSV reports.
Pure Python 3.10+ standard library (matplotlib only for the optional charts).

## Run it (from this folder)

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt                         # only needed for --charts
python analyzer.py                                      # parse ./logs -> ./output, print the risk report
```

| Option | Meaning |
|---|---|
| `--logs DIR` / `--output DIR` | input folder (default `./logs`) / output folder (default `./output`) |
| `--pattern "*.log" "*.txt"` | files to read. **Both `.log` and `.txt` are read by default** (the sample files supplied are `.txt`) |
| `--date 2025-10-20` `--device R1 R3` `--severity ERROR` `--category BGP` `--risk High Critical` | filters (several values allowed, case-insensitive) |
| `--view events\|risks\|both\|none` `--limit N` | what to print on the console (default: risks, 40 rows, `0` = all) |
| `--export-filtered` | also write `events_filtered.csv` / `risk_report_filtered.csv` |
| `--incidents` | creative extra: print correlated incidents (several event types on one device within 15 min, with a probable-cause hypothesis); always written to `output/incidents.csv` |
| `--charts` | bonus: `top_devices.png` and `risk_distribution.png` |
| `--interactive` | text menu to change filters and re-display |

Examples:
```bash
python analyzer.py --device R1 --category BGP --view both
python analyzer.py --date 2025-10-20 --risk High Critical --view both --limit 0
python analyzer.py --category SNMP --device R3 --export-filtered
python analyzer.py --interactive
python -m pytest -q                                     # unit tests (pip install pytest)
```
Categories: `Interface`, `BGP`, `CPU`, `Thermal`, `SNMP/Security` (alias `snmp`), `Other`.

## Files

| Path | Content |
|---|---|
| `log_engine.py` | parsing, classification, detectors, risk summary (no I/O – reused by Task 2) |
| `analyzer.py` | CLI, filters, CSV / SQLite / chart writers |
| `output/events.csv` | all 109 normalized events (+ `Risk_Level` of the finding each event belongs to) |
| `output/risk_report.csv` | `Device, Event, Event_Detail, Count, First_Seen, Last_Seen, Risk_Level, Recommendation` (+ a `Reason` column that explains the level) |
| `output/incidents.csv` | correlated incidents with probable cause and timeline (creative extra) |
| `output/network_events.db` | SQLite: tables `events` and `risk_summary` |
| `output/*.png` | bonus charts |
| `screenshots/console_*.txt` | copied console output: full run, date+risk filter, device+category filter |

Result on the supplied logs: 109 events, 38 risk rows → **1 Critical, 6 High, 13 Medium, 18 Low**.

## Detection rules (as implemented)

| Risk | Rule |
|---|---|
| Interface flap | same device+interface `down` → `up` within 5 min. **Medium** if ≥2 flaps start within one hour, else Low |
| BGP instability | neighbor `established` → `went down` within 10 min = **Medium**; more than 2 BGP down events for a device in one day = **High** |
| CPU spike | "exceeded N%" with **N > 80**. Low; **High** if >2 spikes within one hour; **Critical** if any N ≥ 95 |
| SNMP auth failure | grouped by device + source IP; **High** if the same IP fails ≥2 times on the same device, else Low |
| Thermal alarm | `exceeded threshold` → `returned to normal` per sensor; recovery time stored in `events.duration_seconds` and shown in `Reason` |

## Assumptions and known limitations

* **CPU "exceeded 80%" is not counted as a spike** because the requirement says *greater than* 80 %. Two such lines exist (R2 on 10-19, R4 on 10-20); they stay in `events.csv` with no risk. Change `CPU_SPIKE_THRESHOLD` in `log_engine.py` if `>= 80` was intended.
* Where the brief gives no number I chose: Medium for every BGP established→down pair; Medium for ≥3 input-error lines on one interface in a day; Medium when ≥3 *different* IPs fail SNMP on one device in a day (`SNMP Multi-Source Probing` – e.g. R3 on 10-20, five different sources, each only once, so the "repeated source IP" High rule does not apply); thermal Medium at ≥5 min / High at ≥15 min or never recovered. All are constants at the top of `log_engine.py`.
* Log lines are sorted by timestamp before analysis (several files contain out-of-order lines, e.g. R1 08:46 after 08:50).
* `risk_report.csv` merges findings with the same Device + Event + Event_Detail across the whole date range (count is summed, risk is the worst, `Reason` lists each day). `--date` therefore keeps any merged row whose first/last-seen range touches that date, so its Count can include other days.
* Timestamps carry no time zone; a "down" with no later "up" is not reported as a flap; "line protocol is up" lines are stored but not scored; unparsable lines are skipped and reported on the console.
* The `Other` category exists but none of the supplied lines fall into it.
