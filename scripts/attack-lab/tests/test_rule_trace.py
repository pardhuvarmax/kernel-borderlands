import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..")))
import rule_trace as rt

SEC = 10**9
J = [
    "1000.500000 host kb-sensor[1]: [BEHAVIOR ENGINE] PID=11 COMM=sh State transition: SAFE -> OBSERVED (Reason: FIRST_ANOMALY, Chain: first_anomaly_observed)",
    "1001.000000 host kb-sensor[1]: [BEHAVIOR ENGINE] PID=11 COMM=sh State transition: OBSERVED -> SUSPICIOUS (Reason: SHELL_SPAWN, Chain: shell_spawn_suspicious)",
    "1002.000000 host kb-sensor[1]: [BEHAVIOR ENGINE] PID=12 COMM=C1 CompilerThre State transition (entropy): SUSPICIOUS -> BORDERLANDS (Reason: RWX_MEMORY, Chain: rwx_memory_abuse)",
    "1003.000000 host kb-sensor[1]: [BEHAVIOR ENGINE] PID=99 COMM=python3 State transition: OBSERVED -> SUSPICIOUS (Reason: CRED_FILE_ACCESS, Chain: cred_file_access_suspicious)",
    "1004.000000 host kb-sensor[1]: something unrelated",
]


def test_parse_journal_reads_pid_comm_reason_chain_and_entropy_kind():
    ts = list(rt.parse_journal(J))
    assert [t["pid"] for t in ts] == [11, 11, 12, 99]
    assert ts[2]["comm"] == "C1 CompilerThre" and ts[2]["reason"] == "RWX_MEMORY" and ts[2]["chain"] == "rwx_memory_abuse"
    assert ts[1]["from"] == "OBSERVED" and ts[1]["to"] == "SUSPICIOUS"
    assert ts[0]["ts_ns"] == 1000 * SEC + SEC // 2


def rec(scen, mode, pids, start, end, ok=True):
    return {"lidds_scenario": scen, "mode": mode, "pids": pids, "start_ns": int(start * SEC), "end_ns": int(end * SEC), "attack_ok": ok}


def test_attribution_uses_pid_and_window_and_excludes_harness_pids():
    ts = list(rt.parse_journal(J))
    recs = [rec("EPS", "exploit", [11, 12], 1000, 1001.5 if False else 1001), rec("EPS", "normal", [12], 1001, 1003)]
    per, unmatched = rt.attribute(ts, recs)
    assert len(per[0]) == 2          # pid 11 twice, in window; pid 12 at 1002 is outside [1000,1001]
    assert len(per[1]) == 1          # pid 12 at 1002
    assert unmatched == 1            # pid 99 is a harness pid, matched to nobody


def test_summarize_skips_invalid_attacks_and_counts_rules():
    ts = list(rt.parse_journal(J))
    recs = [rec("EPS", "exploit", [11], 1000, 1002), rec("EPS", "exploit", [11], 1000, 1002, ok=False)]
    per, _ = rt.attribute(ts, recs)
    res = rt.summarize(recs, per)
    e = res[("EPS", "exploit")]
    assert e["runs"] == 1
    assert e["rules"][("OBSERVED", "SUSPICIOUS", "SHELL_SPAWN", "shell_spawn_suspicious")] == 1


def test_main_reports_and_writes_json(tmp_path, capsys):
    corpus = tmp_path / "c"
    corpus.mkdir()
    (corpus / "labels.jsonl").write_text(json.dumps(rec("EPS", "normal", [11], 1000.5, 1004)) + "\n")
    j = tmp_path / "j.txt"
    j.write_text("\n".join(J) + "\n")
    out = tmp_path / "o.json"
    assert rt.main(["--corpus", str(corpus), "--journal", str(j), "--json", str(out)]) == 0
    text = capsys.readouterr().out
    assert "SHELL_SPAWN" in text and "journal span covers corpus: yes" in text
    assert json.loads(out.read_text())["EPS|normal"]["runs"] == 1


def test_main_fails_loudly_on_a_journal_without_transitions(tmp_path):
    corpus = tmp_path / "c"
    corpus.mkdir()
    (corpus / "labels.jsonl").write_text(json.dumps(rec("EPS", "normal", [1], 0, 1)) + "\n")
    j = tmp_path / "j.txt"
    j.write_text("1000.0 host x: nothing here\n")
    assert rt.main(["--corpus", str(corpus), "--journal", str(j)]) == 2


def test_summarize_accepts_synthetic_runner_records_with_kind_and_scenario():
    ts = list(rt.parse_journal(J))
    recs = [{"scenario": "credential_access", "kind": "attack", "pids": [11], "start_ns": 1000 * SEC, "end_ns": 1002 * SEC}]
    per, _ = rt.attribute(ts, recs)
    res = rt.summarize(recs, per)
    assert res[("credential_access", "attack")]["runs"] == 1
