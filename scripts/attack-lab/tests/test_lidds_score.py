import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import lidds_score as ls  # noqa: E402


def rec(mode, scen, pids, audit, ok=None, start=0, end=3_600_000_000_000):
    return {"mode": mode, "lidds_scenario": scen, "attack_ok": ok, "pids": pids, "start_ns": start, "end_ns": end,
            "kbd_audit": [{"action": a, "subject": s} for a, s in audit]}


def write(recs):
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "labels.jsonl"), "w") as f:
        for r in recs:
            f.write(json.dumps(r) + "\n")
    return d


def test_classify_counts_only_victim_family_pids():
    r = rec("exploit", "X", [10], [("ZONE_SAFE_TO_BORDERLANDS", "pid=10 comm=a"), ("ZONE_SAFE_TO_BORDERLANDS", "pid=99 comm=b"),
                                   ("OBSERVE_ONLY_WOULD_CGROUP_THROTTLE", "pid=99 comm=b")], ok=True)
    c = ls.classify(r)
    assert c["bord"] and c["susp"] and not c["would"] and not c["exfil"] and not c["other_alert"]


def test_exfil_chain_and_other_alerts_are_separate():
    r = rec("exploit", "X", [10], [("EXFIL_CHAIN_SUSPECTED", "pid=10 comm=a dest=1.2.3.4"), ("SOME_OTHER_ALERT", "pid=10")], ok=True)
    c = ls.classify(r)
    assert c["exfil"] and c["other_alert"]


def test_invalid_exploits_are_listed_not_scored_and_hours_counted():
    d = write([rec("exploit", "A", [1], [], ok=False), rec("exploit", "A", [1], [("ZONE_SAFE_TO_SUSPICIOUS", "pid=1")], ok=True),
               rec("normal", "A", [2], [("ZONE_SUSPICIOUS_TO_BORDERLANDS", "pid=2")])])
    rows, hours, bord, invalid = ls.score([d])
    assert rows[("A", "exploit")]["n"] == 1 and rows[("A", "exploit")]["susp"] == 1
    assert invalid["A"] == 1 and abs(hours["A"] - 1.0) < 1e-9 and bord["A"] == 1


def test_wilson_bounds():
    lo, hi = ls.wilson(0, 5)
    assert lo == 0.0 and 0.40 < hi < 0.46
    assert ls.wilson(0, 0) == (0.0, 0.0)
