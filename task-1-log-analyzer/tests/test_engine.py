import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import log_engine as le


def run(text):
    events, skipped = le.parse_text(text, "t.log")
    le.assign_ids(events)
    findings, summary = le.analyze(events)
    return events, skipped, summary


def risk(summary, event, detail=None):
    rows = [r for r in summary if r["event"] == event and (detail is None or r["event_detail"] == detail)]
    return rows[0]["risk_level"] if rows else None


def test_parse_fields_and_unsorted_input():
    ev, sk, _ = run("2025-01-01 10:05:00 R1 ERROR SNMP authentication failure from 10.0.0.9\n"
                    "garbage line\n2025-01-01 10:00:00 R1 INFO CPU utilization exceeded 91%\n")
    assert len(sk) == 1 and [e["category"] for e in ev] == ["CPU", "SNMP/Security"]   # sorted by time
    assert ev[0]["threshold"] == 91 and ev[1]["source_ip"] == "10.0.0.9"


def test_interface_flap_medium_when_repeated_in_hour():
    text = ("2025-01-01 10:00:00 R1 INFO Interface Gi0/1 changed state to down\n2025-01-01 10:00:30 R1 INFO Interface Gi0/1 changed state to up\n"
            "2025-01-01 10:20:00 R1 INFO Interface Gi0/1 changed state to down\n2025-01-01 10:20:20 R1 INFO Interface Gi0/1 changed state to up\n")
    assert risk(run(text)[2], "Interface Flap") == "Medium"
    assert risk(run(text.replace("10:20:00", "12:20:00").replace("10:20:20", "12:20:20"))[2], "Interface Flap") == "Low"


def test_down_longer_than_5_minutes_is_not_a_flap():
    text = ("2025-01-01 10:00:00 R1 INFO Interface Gi0/1 changed state to down\n2025-01-01 10:06:00 R1 INFO Interface Gi0/1 changed state to up\n")
    assert risk(run(text)[2], "Interface Flap") is None


def test_bgp_established_then_down_within_10_min_and_daily_limit():
    text = ("2025-01-01 10:00:00 R1 INFO BGP neighbor 1.1.1.1 established\n2025-01-01 10:09:00 R1 INFO BGP neighbor 1.1.1.1 went down\n")
    assert risk(run(text)[2], "BGP Instability") == "Medium"
    slow = text.replace("10:09:00", "10:11:00")
    assert risk(run(slow)[2], "BGP Instability") is None
    three = "".join(f"2025-01-01 1{i}:00:00 R1 INFO BGP neighbor 1.1.1.{i} went down\n" for i in range(3))
    assert risk(run(three)[2], "BGP Excessive Down Events") == "High"


def test_cpu_thresholds_are_strict_and_critical_at_95():
    assert risk(run("2025-01-01 10:00:00 R1 INFO CPU utilization exceeded 80%\n")[2], "CPU Spike") is None   # not > 80
    assert risk(run("2025-01-01 10:00:00 R1 INFO CPU utilization exceeded 81%\n")[2], "CPU Spike") == "Low"
    assert risk(run("2025-01-01 10:00:00 R1 INFO CPU utilization exceeded 95%\n")[2], "CPU Spike") == "Critical"
    three = "".join(f"2025-01-01 10:{m}:00 R1 INFO CPU utilization exceeded 85%\n" for m in ("00", "10", "20"))
    assert risk(run(three)[2], "CPU Spike") == "High"


def test_snmp_repeated_source_is_high_and_thermal_recovery_duration():
    snmp = "".join(f"2025-01-01 10:00:{s}0 R1 ERROR SNMP authentication failure from 10.0.0.5\n" for s in range(2))
    assert risk(run(snmp)[2], "SNMP Authentication Failure", "10.0.0.5") == "High"
    ev, _, summary = run("2025-01-01 10:00:00 R1 WARNING Temperature sensor 2 exceeded threshold\n"
                         "2025-01-01 10:01:30 R1 INFO Temperature sensor 2 returned to normal\n")
    assert [e["duration_seconds"] for e in ev if e["event_type"] == "temp_exceeded"] == [90]


def test_incident_correlation_respects_order_and_gap():
    def incidents(text):
        events, _ = le.parse_text(text, "t.log")
        le.assign_ids(events)
        findings, _ = le.analyze(events)
        return le.correlate_incidents(findings)
    flap_then_bgp = ("2025-01-01 10:00:00 R1 INFO Interface Gi0/1 changed state to down\n2025-01-01 10:00:20 R1 INFO Interface Gi0/1 changed state to up\n"
                     "2025-01-01 10:05:00 R1 INFO BGP neighbor 1.1.1.1 established\n2025-01-01 10:06:00 R1 INFO BGP neighbor 1.1.1.1 went down\n")
    inc = incidents(flap_then_bgp)
    assert len(inc) == 1 and "likely trigger" in inc[0]["hypothesis"]
    bgp_first = ("2025-01-01 09:50:00 R1 INFO BGP neighbor 1.1.1.1 established\n2025-01-01 09:51:00 R1 INFO BGP neighbor 1.1.1.1 went down\n"
                 "2025-01-01 10:00:00 R1 INFO Interface Gi0/1 changed state to down\n2025-01-01 10:00:20 R1 INFO Interface Gi0/1 changed state to up\n")
    assert "separate issue" in incidents(bgp_first)[0]["hypothesis"]
    far_apart = flap_then_bgp.replace("10:05:00", "11:05:00").replace("10:06:00", "11:06:00")
    assert incidents(far_apart) == []          # > 15 min apart -> no incident
