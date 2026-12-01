"""Offline tests for the tool comparison kit (no Falco, no Tetragon, no VM)."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import compare  # noqa: E402


def test_drafts_are_consistent_with_the_lab():
    assert compare.validate() == []


def test_validate_catches_problems():
    t = compare.load_truth()
    t["scenarios"].pop("credential_dump")
    assert any("credential_dump" in p for p in compare.validate(t))
    t = compare.load_truth()
    t["scenarios"]["benign_idle"]["expect_alert"] = True
    assert any("benign" in p and "must not expect" in p for p in compare.validate(t))
    t = compare.load_truth()
    t["tools"]["falco"]["read_shadow"] = "No Such Rule"
    assert any("No Such Rule" in p for p in compare.validate(t))
    t = compare.load_truth()
    t["scenarios"]["benign_idle"]["primitives"] = ["not_a_primitive"]
    assert any("unknown primitive" in p for p in compare.validate(t))


def test_prediction_expects_the_hard_negatives_to_fire_single_event_rules():
    t = compare.load_truth()
    p = compare.predict(t, "falco")
    # the matched benign backup reads /etc/shadow through tar, so a single-event rule is predicted to fire
    assert p["benign_backup_etc"]["predicted_alert"] and p["benign_backup_etc"]["hard_negative"]
    assert "KBLAB Read shadow or gshadow" in p["benign_backup_etc"]["predicted_rules"]
    assert not p["benign_compile"]["predicted_alert"] and not p["benign_idle"]["predicted_alert"]
    # beacons are not expressible as a single event: Falco is predicted blind to them
    assert not p["c2_beacon_real"]["predicted_alert"]
    assert "connect_regular" in p["c2_beacon_real"]["not_expressible"]
    assert p["process_injection"]["predicted_alert"] and p["memory_exploit"]["predicted_alert"]


def test_parse_time_ns():
    assert compare.parse_time_ns("1970-01-01T00:00:01Z") == 10**9
    assert compare.parse_time_ns("1970-01-01T00:00:01.5Z") == 1_500_000_000
    assert compare.parse_time_ns("1970-01-01T00:00:00.000000123Z") == 123
    assert compare.parse_time_ns("1970-01-01T05:30:00+05:30") == 0


def test_normalize_falco_and_tetragon():
    f = compare.normalize_falco(json.dumps({"rule": "KBLAB ptrace attach", "time": "1970-01-01T00:00:02Z", "tags": ["kb_lab", "prim:ptrace_attach"],
                                            "output_fields": {"proc.pid": 77}}))
    assert f == {"tool": "falco", "t_ns": 2 * 10**9, "pid": 77, "name": "KBLAB ptrace attach", "prims": ["ptrace_attach"]}
    assert compare.normalize_falco('{"hello": 1}') is None
    k = compare.normalize_tetragon(json.dumps({"process_kprobe": {"process": {"pid": 5}, "policy_name": "kb-ptrace", "function_name": "sys_ptrace"},
                                               "time": "1970-01-01T00:00:03Z"}))
    assert k["pid"] == 5 and k["name"] == "kb-ptrace"
    x = compare.normalize_tetragon(json.dumps({"process_exec": {"process": {"pid": 9, "binary": "/usr/bin/sudo", "arguments": "-n cat /etc/shadow"}},
                                               "time": "1970-01-01T00:00:03Z"}))
    assert x["prims"] == ["sudo_exec"]
    assert compare.normalize_tetragon(json.dumps({"process_exec": {"process": {"pid": 9, "binary": "/usr/bin/ls", "arguments": ""}},
                                                  "time": "1970-01-01T00:00:03Z"})) is None


def test_exec_postfilter():
    assert compare.tetragon_exec_postfilter("/usr/bin/tar", "czf /tmp/x /etc/shadow") == ["tar_secrets"]
    assert compare.tetragon_exec_postfilter("/tmp/kbwd/cat2", "/etc/shadow") == ["renamed_binary_exec"]
    assert compare.tetragon_exec_postfilter("/usr/bin/ls", "-l") == []


def _execs():
    s = 100 * 10**9
    return [
        {"execution_id": "a1", "scenario": "process_injection", "start_ns": s, "end_ns": s + 8 * 10**9, "first_malicious_ns": s + 10**8, "pids": {10, 11}},
        {"execution_id": "b1", "scenario": "benign_backup_etc", "start_ns": s + 20 * 10**9, "end_ns": s + 34 * 10**9, "first_malicious_ns": 0, "pids": {20, 21}},
        {"execution_id": "c1", "scenario": "benign_compile", "start_ns": s + 40 * 10**9, "end_ns": s + 50 * 10**9, "first_malicious_ns": 0, "pids": {30}},
    ]


def test_score_recall_false_positives_and_hard_negatives():
    t = compare.load_truth()
    s = 100 * 10**9
    alerts = [
        {"tool": "x", "t_ns": s + 3 * 10**8, "pid": 11, "name": "r", "prims": []},          # attack detected
        {"tool": "x", "t_ns": s + 25 * 10**9, "pid": 21, "name": "r", "prims": []},        # hard negative flagged
        {"tool": "x", "t_ns": s + 300 * 10**9, "pid": 999, "name": "r", "prims": []},      # background
        {"tool": "x", "t_ns": s + 3 * 10**8, "pid": 21, "name": "r", "prims": []},         # right pid, wrong time: not attributed
    ]
    r = compare.score(alerts, _execs(), t)
    assert r["totals"]["attack"] == [1, 1]
    assert r["totals"]["hard_negative"] == [1, 1]
    assert r["totals"]["benign"] == [0, 1]
    assert r["background_alerts"] == 2
    assert abs(r["per_scenario"]["process_injection"]["latency_ms"][0] - 200.0) < 1e-6
    assert "attack recall 1/1" in compare.render(r)


def test_alert_without_pid_falls_back_to_the_window():
    s = 100 * 10**9
    a = {"tool": "x", "t_ns": s + 2 * 10**9, "pid": None, "name": "r", "prims": []}
    assert compare.attribute(a, _execs())["execution_id"] == "a1"


def test_falco_metrics_snapshot_is_not_an_alert():
    # no pid, so window attribution would otherwise count it as an alert in whatever execution is running
    line = json.dumps({"rule": "Falco internal: metrics snapshot", "time": "2026-11-23T22:05:30.000000000Z",
                       "output_fields": {"evt.time": 1}, "tags": []})
    assert compare.normalize_falco(line) is None
