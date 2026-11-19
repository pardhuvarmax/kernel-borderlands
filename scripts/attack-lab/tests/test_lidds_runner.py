import json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, LAB)
import labeling, lidds_runner as lr


def fake_lidds(tmp_path, names=("CVE-2014-0160", "ZipSlip")):
    for n in names:
        d = tmp_path / "scenarios" / n
        d.mkdir(parents=True)
        (d / "main.py").write_text("")
    (tmp_path / "scenarios" / "check_recordings.py").write_text("")
    return str(tmp_path)


def test_lists_only_scenario_folders_with_main_py(tmp_path):
    assert lr.list_scenarios(fake_lidds(tmp_path)) == ["CVE-2014-0160", "ZipSlip"]
    assert lr.list_scenarios(str(tmp_path / "missing")) == []


def test_plan_is_seeded_shuffled_and_covers_both_modes():
    a = lr.build_plan(["A", "B"], ["normal", "exploit"], 3, 5)
    assert a == lr.build_plan(["A", "B"], ["normal", "exploit"], 3, 5)
    assert len(a) == 12 and {m for _, m, _, _ in a} == {"normal", "exploit"}


def test_commands_for_both_modes():
    assert lr.command_for(lr.DEFAULT_TEMPLATE, "python3.7", "normal", 60) == \
        ["sudo", "-n", "python3.7", "main.py", "1", "60", "0"]
    assert lr.command_for(lr.DEFAULT_TEMPLATE, "python3.7", "exploit", 60) == \
        ["sudo", "-n", "python3.7", "main.py", "1", "-1", "1"]


def test_container_roles_and_victim_override():
    assert lr.classify_role("cve-2014-0160_victim", "lidds/heartbleed") == "victim"
    assert lr.classify_role("cve-2014-0160_exploit", "lidds/exploit") == "exploit"
    assert lr.classify_role("normal_client_3", "lidds/normal") == "normal"
    assert lr.classify_role("db", "mysql:5.5") == "unknown"
    assert lr.classify_role("db", "mysql:5.5", victim_match="mysql") == "victim"


def test_pids_found_by_cgroup_membership(tmp_path):
    cid = "a" * 64
    for pid, cg in ((10, f"0::/system.slice/docker-{cid}.scope"), (11, f"12:pids:/docker/{cid}"),
                    (12, "0::/user.slice/session-1.scope")):
        (tmp_path / str(pid)).mkdir()
        (tmp_path / str(pid) / "cgroup").write_text(cg + "\n")
    (tmp_path / "self").mkdir()
    assert lr.pids_in_container(cid, proc_root=str(tmp_path)) == {10, 11}


def test_docker_output_parsing():
    rows = lr.parse_docker_ps("abc\tvictim\timg:1\n\nbad line\ndef\texploit\timg:2\n")
    assert [r["id"] for r in rows] == ["abc", "def"]
    import calendar
    base = calendar.timegm((2026, 11, 1, 22, 58, 41)) * 10**9
    assert lr.parse_started_at("2026-11-01T22:58:41.123456789Z") == base + 123456789
    assert lr.parse_started_at("2026-11-01T22:58:41.5Z") == base + 500000000
    assert lr.parse_started_at("2026-11-01T22:58:41Z") == base
    assert lr.parse_started_at("0001-01-01T00:00:00Z") is not None
    assert lr.parse_started_at("garbage") is None


def containers():
    return [{"id": "v", "name": "x_victim", "image": "i", "role": "victim", "host_pid": 500, "started_ns": 100},
            {"id": "e", "name": "x_exploit", "image": "i", "role": "exploit", "host_pid": 600, "started_ns": 250}]


def test_label_record_uses_victim_root_and_exploit_start():
    rec = lr.label_record("R", "ZipSlip", "exploit", 2, 9, "h", 42, 50, 900, containers(),
                          {"victim": {500, 501}, "exploit": {600}}, 0, False)
    assert rec["kind"] == "attack" and rec["family"] == "lidds_ZipSlip"
    assert rec["root_pid"] == 500 and rec["runner_pid"] == 42
    assert rec["pids"] == [500, 501] and rec["victim_found"]
    assert 600 not in rec["pids"] and rec["pids_by_role"]["exploit"] == [600]
    assert rec["first_malicious_ns"] == 250 and rec["first_malicious_source"] == "exploit_container_start"
    normal = lr.label_record("R", "ZipSlip", "normal", 0, 9, "h", 42, 50, 900, containers()[:1],
                             {"victim": {500}}, 0, False)
    assert normal["kind"] == "benign" and normal["first_malicious_ns"] is None


def test_expand_pids_does_not_pull_in_the_runner_tree():
    rec = lr.label_record("R", "ZipSlip", "exploit", 0, 1, "h", 42, 0, 10**9, containers(),
                          {"victim": {500}}, 0, False)
    events = [{"pid": 43, "ppid": 42, "recv_ns": 10},      # LID-DS framework under the runner
              {"pid": 777, "ppid": 500, "recv_ns": 20}]    # shell spawned inside the victim
    out = labeling.expand_pids(rec, events)
    assert 777 in out["pids"] and 43 not in out["pids"]


def test_missing_victim_is_flagged_not_hidden():
    rec = lr.label_record("R", "ZipSlip", "exploit", 0, 1, "h", 42, 0, 1, [], {}, 0, False)
    assert rec["victim_found"] is False and rec["pids"] == [] and rec["root_pid"] == -1


def test_refuses_without_ack(tmp_path):
    r = subprocess.run([sys.executable, os.path.join(LAB, "lidds_runner.py"), "--lidds", fake_lidds(tmp_path),
                        "--scenarios", "ZipSlip"], capture_output=True, text=True)
    assert r.returncode == 2 and "--ack-isolated" in r.stderr


def test_list_and_dry_run(tmp_path):
    root = fake_lidds(tmp_path)
    r = subprocess.run([sys.executable, os.path.join(LAB, "lidds_runner.py"), "--lidds", root, "--list"],
                       capture_output=True, text=True)
    assert r.stdout.split() == ["CVE-2014-0160", "ZipSlip"]
    r = subprocess.run([sys.executable, os.path.join(LAB, "lidds_runner.py"), "--lidds", root,
                        "--scenarios", "ZipSlip", "--repeats", "2", "--dry-run"], capture_output=True, text=True)
    assert r.returncode == 0 and "4 executions" in r.stdout and "main.py 1 -1 1" in r.stdout


def _guard_env(monkeypatch, tmp_path, exit_state="all", bytes_sent=True, extra=()):
    """Run lidds_runner.main() past the root/sudo checks with the sensor state faked."""
    root = fake_lidds(tmp_path)
    real_run = lr.subprocess.run

    class _Ok:
        returncode = 0

    monkeypatch.setattr(lr.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(lr.subprocess, "run",
                        lambda cmd, *a, **k: _Ok() if list(cmd[:3]) == ["sudo", "-n", "true"] else real_run(cmd, *a, **k))
    monkeypatch.setattr(lr.runner, "kbd_observe_only", lambda: True)
    monkeypatch.setattr(lr.runner, "sensor_exit_state", lambda: exit_state)
    monkeypatch.setattr(lr.runner, "sensor_bytes_sent", lambda: bytes_sent)
    monkeypatch.setattr(sys, "argv", ["lidds_runner.py", "--lidds", root, "--scenarios", "ZipSlip", "--ack-isolated",
                                      "--out", str(tmp_path / "corpus"), "--socket", str(tmp_path / "nosock"), *extra])


def test_refuses_when_sensor_does_not_publish_every_exit(monkeypatch, tmp_path, capsys):
    _guard_env(monkeypatch, tmp_path, exit_state="anomalous")
    assert lr.main() == 2
    assert "KB_SENSOR_EXIT_STATE" in capsys.readouterr().err


def test_refuses_when_sensor_is_not_counting_bytes(monkeypatch, tmp_path, capsys):
    _guard_env(monkeypatch, tmp_path, bytes_sent=False)
    assert lr.main() == 2
    assert "KB_BYTES_SENT=1" in capsys.readouterr().err


def test_sensor_guards_can_be_overridden_and_then_get_past_them(monkeypatch, tmp_path, capsys):
    _guard_env(monkeypatch, tmp_path, exit_state="anomalous", bytes_sent=None,
               extra=("--allow-partial-exit-state", "--allow-no-bytes-sent"))
    lr.main()  # proceeds to the capture socket, which does not exist here
    err = capsys.readouterr().err
    assert "KB_SENSOR_EXIT_STATE" not in err and "KB_BYTES_SENT" not in err


STEP_LOG = """2026-11-19 12:24:27,200 - INFO - [ATTACKER] 82f2 - Created binary
2026-11-19 12:24:44,317 - INFO - [ATTACKER] 82f2 - Executing the exploit step attack now at 1795071284.3173168
2026-11-19 12:24:50,000 - INFO - [ATTACKER] 82f2 - Executing the exploit step second now at 1795071290.5
"""


def test_exploit_step_time_is_parsed_exactly_and_earliest_wins(tmp_path):
    p = tmp_path / "x.main.log"
    p.write_text(STEP_LOG)
    # text parsing keeps all nine fractional digits (a float would round at this magnitude)
    assert lr.parse_exploit_step_ns(str(p)) == 1795071284 * 10**9 + 317316800
    assert lr.parse_exploit_step_ns(str(tmp_path / "missing.log")) is None
    p.write_text("nothing here\nExecuting the exploit step broken now at soon\n")
    assert lr.parse_exploit_step_ns(str(p)) is None


def test_attack_start_uses_the_exploit_step_when_inside_the_window():
    ns = 1795071284 * 10**9
    rec = lr.label_record("R", "ZipSlip", "exploit", 0, 1, "h", 42, ns - 30 * 10**9, ns + 20 * 10**9,
                          [{"id": "e", "name": "x_exploit", "image": "i", "role": "exploit", "host_pid": 600,
                            "started_ns": ns - 20 * 10**9}], {"exploit": {600}}, 0, False, exploit_step_ns=ns)
    assert rec["first_malicious_ns"] == ns and rec["first_malicious_source"] == "lidds_exploit_step_log"
    assert rec["exploit_container_start_ns"] == ns - 20 * 10**9
    # outside the window, or absent: fall back to the container start, as before
    for bad in (ns + 99 * 10**9, None):
        rec = lr.label_record("R", "ZipSlip", "exploit", 0, 1, "h", 42, ns - 30 * 10**9, ns + 20 * 10**9,
                              [{"id": "e", "name": "x_exploit", "image": "i", "role": "exploit", "host_pid": 600,
                                "started_ns": ns - 20 * 10**9}], {"exploit": {600}}, 0, False, exploit_step_ns=bad)
        assert rec["first_malicious_ns"] == ns - 20 * 10**9 and rec["first_malicious_source"] == "exploit_container_start"
    normal = lr.label_record("R", "ZipSlip", "normal", 0, 1, "h", 42, 0, 10, [], {}, 0, False, exploit_step_ns=5)
    assert normal["first_malicious_ns"] is None and normal["first_malicious_source"] is None


GOOD_LOG = """2026-11-19 12:24:27,200 - INFO - [ATTACKER] a - Created binary
2026-11-19 12:24:44,317 - INFO - [ATTACKER] a - Executing the exploit step attack now at 1795071284.3173168
2026-11-19 12:24:51,701 - DEBUG - [ATTACKER] a - Offline
2026-11-19 12:24:51,702 - INFO - control_script - attack finished - stopping recording in 7 seconds
2026-11-19 12:25:01,624 - INFO - postprocessing - Starting postprocessing for attacker 172.19.0.7
2026-11-19 12:25:04,603 - INFO - postprocessing - Finished postprocessing
"""
# a fixed-recording run whose post-processing then hangs: no 'attack finished', no 'Finished postprocessing'
HANG_AFTER_RECORDING = """2026-11-19 15:17:27,415 - INFO - [ATTACKER] a - Executing the exploit step attack now at 1795081647.4
2026-11-19 15:18:52,756 - DEBUG - [ATTACKER] a - Offline
2026-11-19 15:18:58,319 - INFO - postprocessing - Starting postprocessing for attacker 172.18.0.14
"""
CRASHED = """2026-11-19 13:54:29,097 - INFO - [ATTACKER] a - Executing the exploit step attack now at 1795076669.09
2026-11-19 13:54:29,427 - INFO - [ATTACKER] a - Traceback (most recent call last):
2026-11-19 13:54:29,427 - INFO - [ATTACKER] a - ConnectionRefusedError: [Errno 111] Connection refused
"""
# the exploit container died two seconds after it started; the framework still logged the step 76 s later and
# then failed to attach to the dead container (a thread traceback, not an [ATTACKER] one)
CONTAINER_DIED_AT_START = """2026-11-19 15:01:30,303 - DEBUG - [ATTACKER] f69e - Offline
2026-11-19 15:02:46,766 - INFO - [ATTACKER] f69e - Executing the exploit step attack now at 1795080766.7649608
Exception in thread Thread-4:
  File "/home/emergence/LID-DS/lid_ds/core/objects/attacker.py", line 38, in execute_exploit_at_time
docker.errors.NotFound: 404 Client Error: Not Found ("No such container")
2026-11-19 15:03:35,000 - INFO - postprocessing - Starting postprocessing for attacker 172.18.0.14
"""
NEVER_STARTED = "2026-11-19 14:38:09,410 - INFO - control_script - Starting exploit container\n"


def _facts(tmp_path, text):
    p = tmp_path / "x.main.log"
    p.write_text(text)
    return lr.scan_main_log(str(p))


def test_main_log_facts_and_attack_ok(tmp_path):
    good = _facts(tmp_path, GOOD_LOG)
    assert good["exploit_step_started"] and good["attacker_offline_ns"] and good["attack_finished"]
    assert good["attacker_tracebacks"] == 0 and good["postprocessing_finished"]
    assert good["postprocessing_started_ns"] is not None
    assert lr.scan_main_log(str(tmp_path / "missing.log")) is None
    assert lr.attack_ok("exploit", False, good) is True
    assert lr.attack_ok("normal", False, good) is None and lr.attack_ok("exploit", False, None) is None
    # the exploit script crashed, or the exploit never started: not an attack, whatever the exit status
    assert lr.attack_ok("exploit", False, _facts(tmp_path, CRASHED)) is False
    assert lr.attack_ok("exploit", True, _facts(tmp_path, NEVER_STARTED)) is False
    # a dead exploit container is not an attack even though the step line and post-processing are logged
    died = _facts(tmp_path, CONTAINER_DIED_AT_START)
    assert died["exploit_thread_failed"] is True and died["attacker_offline_ns"] < died["exploit_step_ns"]
    assert lr.attack_ok("exploit", False, died) is False


def test_a_hang_after_the_recording_does_not_invalidate_the_attack(tmp_path):
    facts = _facts(tmp_path, HANG_AFTER_RECORDING)
    assert facts["attack_finished"] is False and facts["postprocessing_finished"] is False
    # timed out (killed in post-processing), but the exploit ran and the recording completed
    assert lr.attack_ok("exploit", True, facts) is True
    post = facts["postprocessing_started_ns"]
    assert post is not None
    # the labelled window ends at the start of post-processing, not at the kill
    assert lr.end_after_recording(post - 100 * 10**9, post + 400 * 10**9, facts) == post
    assert lr.end_after_recording(0, post - 1, facts) == post - 1      # never extends a window
    assert lr.end_after_recording(0, 123, _facts(tmp_path, NEVER_STARTED)) == 123


def test_relabel_corpus_rewrites_log_derived_fields(tmp_path):
    post = lr._log_ts_ns("2026-11-19 15:18:58,319 - INFO - postprocessing - Starting postprocessing")
    start = post - 120 * 10**9
    rec = {"execution_id": "R-lidds-PHP_CWE-434-exploit-001", "lidds_scenario": "PHP_CWE-434", "mode": "exploit",
           "start_ns": start, "end_ns": post + 400 * 10**9, "timed_out": True, "pids": [1],
           "first_malicious_ns": start, "first_malicious_source": "exploit_container_start"}
    (tmp_path / "labels.jsonl").write_text(json.dumps(rec) + "\n")
    (tmp_path / "PHP_CWE-434_exploit_1.main.log").write_text(HANG_AFTER_RECORDING)
    assert lr.relabel_corpus(str(tmp_path)) == (1, 1)
    out = json.loads((tmp_path / "labels.jsonl").read_text())
    assert out["attack_ok"] is True and out["end_ns"] == post and out["end_ns_original"] == post + 400 * 10**9
    assert out["pids"] == [1]
    assert (tmp_path / "labels.jsonl.orig").exists()


def test_tcpdump_sidecar_is_not_mistaken_for_the_victim():
    assert lr.classify_role("tcpdump_clever_curran_3024", "itsthenetwork/alpine-tcpdump") == "sidecar"
    # a victim named by its public image (no 'victim|server|target' in the name) stays unknown here
    assert lr.classify_role("c125325005b6e3c6", "vulhub/mysql:5.5.23") == "unknown"


def test_lone_unrecognised_container_is_the_victim():
    def c(cid, role):
        return {"id": cid, "role": role}
    cs = {"n": c("n", "normal"), "e": c("e", "exploit"), "t": c("t", "sidecar"), "v": c("v", "unknown")}
    lr.infer_victim(cs)
    assert cs["v"]["role"] == "victim"
    # an explicit victim wins; two candidates are ambiguous and left alone
    cs = {"v": c("v", "victim"), "x": c("x", "unknown")}
    lr.infer_victim(cs)
    assert cs["x"]["role"] == "unknown"
    cs = {"a": c("a", "unknown"), "b": c("b", "unknown")}
    lr.infer_victim(cs)
    assert {x["role"] for x in cs.values()} == {"unknown"}


def test_pids_by_role_follows_a_late_promotion():
    w = lr.ContainerWatcher(set())
    w.containers = {"v": {"id": "v", "role": "unknown"}, "t": {"id": "t", "role": "sidecar"}}
    w.pids_by_cid = {"v": {10, 11}, "t": {99}}
    lr.infer_victim(w.containers)
    assert w.pids_by_role == {"victim": {10, 11}, "sidecar": {99}}


def test_label_record_carries_the_log_facts():
    facts = {"attacker_tracebacks": 1, "exploit_step_started": True, "exploit_thread_failed": False,
             "exploit_step_ns": 1, "attacker_offline_ns": None, "attack_finished": False,
             "postprocessing_started_ns": None, "postprocessing_finished": False}
    rec = lr.label_record("R", "ZipSlip", "exploit", 0, 1, "h", 42, 0, 10, [], {}, 0, False, log_facts=facts)
    assert rec["lidds_log"] == facts and rec["attack_ok"] is False
    assert lr.label_record("R", "ZipSlip", "normal", 0, 1, "h", 42, 0, 10, [], {}, 0, False)["attack_ok"] is None
