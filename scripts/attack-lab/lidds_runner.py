#!/usr/bin/env python3
"""
KB attack-lab runner for LID-DS 2021 scenarios (real exploits).

Runs LID-DS scenarios (https://github.com/LID-DS/LID-DS, GPL-3.0, kept in its
own checkout, never copied into this repo) while recording kbd's event feed,
and writes a corpus in the SAME format as runner.py, so analyze.py,
baselines.py and labeling.py work on it unchanged:

    <out>/<run_id>/
        events.jsonl     what kbd emitted (+ {"gap":...} markers), no labels
        labels.jsonl     one record per execution (one LID-DS run)
        manifest.json    host, kernel, package, LID-DS revision, seed, ...

Each scenario is run in two modes:
    normal   normal behaviour only            -> kind "benign"
    exploit  normal behaviour + the exploit   -> kind "attack"

LID-DS victims run in Docker, so their processes are not children of this
runner. An execution's pids are the processes inside its VICTIM container,
found by cgroup membership while the run is live, then extended with
labeling.expand_pids for short-lived children. Processes of the exploit and
normal-traffic containers are recorded separately (pids_by_role) and are NOT
part of "pids": an alert on the attacker's own tools is not a detection of the
victim being compromised.

first_malicious_ns is the start time of the exploit container, as reported by
Docker. The exploit's first packet comes after that, so time-to-detect
measured from it is slightly pessimistic (an upper bound).

Usage (as an ordinary user in the `kb` group with passwordless sudo for the
LID-DS commands; LID-DS itself needs root for Docker and Sysdig):

    lidds_runner.py --lidds ~/LID-DS --list
    lidds_runner.py --lidds ~/LID-DS --ack-isolated --scenarios all --repeats 10 --seed 1 --out corpus
    lidds_runner.py --lidds ~/LID-DS --ack-isolated --scenarios CVE-2014-0160 --repeats 1 --dry-run

The LID-DS scenario CLI is not uniform across scenarios and wiki versions.
The default command is
    sudo -n {python} main.py {normal} {seconds} {exploit}
with normal mode = "1 <--normal-seconds> 0" and exploit mode = "1 -1 1"
(-1 = stop when the exploit ends). Check each scenario's README and override
with --cmd-template if a scenario differs.

THIS RUNS REAL EXPLOITS against containers on this host. Only on an isolated
lab VM with no route to other networks (--ack-isolated is required and is your
statement that it is one).
"""
import argparse
import json
import os
import platform
import random
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import runner  # noqa: E402  (shared helpers: kbd checks, audit export, stats)

POLL_S = 0.2
DEFAULT_TEMPLATE = "sudo -n {python} main.py {normal} {seconds} {exploit}"
MODES = {"normal": "benign", "exploit": "attack"}

# Container roles, guessed from container name or image. LID-DS names its
# containers per scenario; override with --victim-match if a scenario differs.
ROLE_PATTERNS = (
    ("sidecar", re.compile(r"tcpdump", re.I)),     # LID-DS's own pcap recorder, never the victim
    ("exploit", re.compile(r"exploit|attack", re.I)),
    ("normal", re.compile(r"normal|client|user", re.I)),
    ("victim", re.compile(r"victim|server|target", re.I)),
)


# ----------------------------------------------------------------------------- pure helpers (tested)

def list_scenarios(lidds_root):
    """LID-DS scenario folders that have a main.py, sorted."""
    sdir = os.path.join(lidds_root, "scenarios")
    if not os.path.isdir(sdir):
        return []
    return sorted(d for d in os.listdir(sdir)
                  if os.path.isfile(os.path.join(sdir, d, "main.py")))


def build_plan(scenarios, modes, repeats, seed):
    """(scenario, mode, repeat, seed) tuples, seeded-shuffled like runner.build_plan."""
    rng = random.Random(seed)
    plan = [(s, m, i, rng.randint(0, 2**31 - 1)) for s in scenarios for m in modes for i in range(repeats)]
    rng.shuffle(plan)
    return plan


def command_for(template, python, mode, normal_seconds):
    if mode == "normal":
        args = {"normal": 1, "seconds": normal_seconds, "exploit": 0}
    elif mode == "exploit":
        args = {"normal": 1, "seconds": -1, "exploit": 1}
    else:
        raise ValueError(f"unknown mode {mode!r}")
    return shlex.split(template.format(python=python, **args))


def classify_role(name, image, victim_match=None):
    """'victim' | 'exploit' | 'normal' | 'unknown' for a container."""
    text = f"{name} {image}"
    if victim_match and re.search(victim_match, text, re.I):
        return "victim"
    for role, pat in ROLE_PATTERNS:
        if pat.search(text):
            return role
    return "unknown"


def pids_in_container(container_id, proc_root="/proc"):
    """Host pids whose cgroup path contains the container's full id
    (cgroup v1 and v2, Docker's docker-<id>.scope and /docker/<id> layouts)."""
    found = set()
    for name in os.listdir(proc_root):
        if not name.isdigit():
            continue
        try:
            with open(os.path.join(proc_root, name, "cgroup")) as f:
                if container_id in f.read():
                    found.add(int(name))
        except OSError:
            continue
    return found


def parse_docker_ps(text):
    """`docker ps --no-trunc --format '{{.ID}}\\t{{.Names}}\\t{{.Image}}'` -> list of dicts."""
    out = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and parts[0]:
            out.append({"id": parts[0], "name": parts[1], "image": parts[2]})
    return out


def parse_started_at(s):
    """Docker's RFC 3339 StartedAt (nanosecond precision, Z) -> epoch ns; None if unparsable."""
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?Z$", s.strip())
    if not m:
        return None
    import calendar
    y, mo, d, h, mi, se, frac = m.groups()
    secs = calendar.timegm((int(y), int(mo), int(d), int(h), int(mi), int(se)))
    frac_ns = int((frac or "0")[:9].ljust(9, "0"))
    return secs * 10**9 + frac_ns


_EXPLOIT_STEP = re.compile(r"Executing the exploit step .*? now at (\d+)(?:\.(\d+))?")


def parse_exploit_step_ns(log_path):
    """Wall-clock ns of the earliest 'Executing the exploit step ... now at <epoch>' line LID-DS wrote to
    its own log (the moment the exploit's first step actually ran), or None if absent or unreadable.
    The epoch is parsed as text, not float: a float cannot hold nanoseconds at this magnitude."""
    best = None
    try:
        with open(log_path, errors="replace") as f:
            for line in f:
                m = _EXPLOIT_STEP.search(line)
                if m:
                    ns = int(m.group(1)) * 10**9 + int((m.group(2) or "0")[:9].ljust(9, "0"))
                    best = ns if best is None else min(best, ns)
    except OSError:
        return None
    return best


_LOG_TS = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),(\d{3})")


def _log_ts_ns(line):
    """Wall-clock ns of a LID-DS log line's leading timestamp (local time, like the runner), or None."""
    m = _LOG_TS.match(line)
    if not m:
        return None
    try:
        return int(time.mktime(time.strptime(m.group(1), "%Y-%m-%d %H:%M:%S"))) * 10**9 + int(m.group(2)) * 10**6
    except (ValueError, OverflowError):
        return None


def scan_main_log(log_path):
    """What LID-DS's own per-execution log says about how the run went: attacker-side tracebacks (the exploit
    script crashed, for example because the victim was not listening yet), whether the exploit's first step ran,
    when the attacker container went offline, whether the thread that runs the exploit raised, the framework's 'attack finished' line (auto-stop mode),
    and when LID-DS started its post-processing, which it only reaches after recording and teardown. None if the
    log cannot be read."""
    tracebacks, step, offline, finished, post_done, post_start = 0, False, None, False, False, None
    step_ns, thread_failed = None, False
    try:
        with open(log_path, errors="replace") as f:
            for line in f:
                if "execute_exploit_at_time" in line:
                    thread_failed = True          # a traceback frame: the thread that runs the exploit raised
                if "[ATTACKER]" in line:
                    if "Traceback" in line:
                        tracebacks += 1
                    elif "Executing the exploit step" in line:
                        step = True
                        m = _EXPLOIT_STEP.search(line)
                        if m:
                            ns = int(m.group(1)) * 10**9 + int((m.group(2) or "0")[:9].ljust(9, "0"))
                            step_ns = ns if step_ns is None else min(step_ns, ns)
                    elif "Offline" in line and offline is None:
                        offline = _log_ts_ns(line)
                elif "attack finished" in line:
                    finished = True
                elif "Starting postprocessing" in line:
                    post_start = _log_ts_ns(line)
                elif "Finished postprocessing" in line:
                    post_done = True
    except OSError:
        return None
    return {"attacker_tracebacks": tracebacks, "exploit_step_started": step, "exploit_thread_failed": thread_failed,
            "exploit_step_ns": step_ns, "attacker_offline_ns": offline,
            "attack_finished": finished, "postprocessing_started_ns": post_start,
            "postprocessing_finished": post_done}


def attack_ok(mode, timed_out, facts):
    """True if an exploit execution looks like a genuine, completed attack: the exploit's first step ran, the
    attacker script raised nothing, and LID-DS got through recording to its post-processing (or reported the
    attack finished). A time-out does NOT disqualify it by itself: LID-DS's post-processing, which re-times the
    attack on a second victim, can hang after the recording is complete (see end_after_recording). None for
    normal runs and when the log was unavailable. A proxy, not proof that the exploit succeeded."""
    if mode != "exploit" or facts is None:
        return None
    recorded = facts["attack_finished"] or facts["postprocessing_started_ns"] is not None
    # the attacker container must still have been alive when the exploit step ran: a container that went offline
    # before the step (it crashed at start) cannot have attacked, even though the framework logs the step
    off, step_ns = facts.get("attacker_offline_ns"), facts.get("exploit_step_ns")
    alive_at_step = off is None or step_ns is None or off >= step_ns - 2 * 10**9
    return bool(facts["exploit_step_started"] and facts["attacker_tracebacks"] == 0
                and not facts.get("exploit_thread_failed") and alive_at_step and recorded)


def end_after_recording(start_ns, end_ns, facts):
    """The execution window ends where LID-DS's post-processing begins (the recording is over; whatever it does
    afterwards, including a hang until the runner's time limit, is not part of the labelled run)."""
    post = facts and facts.get("postprocessing_started_ns")
    return post if post and start_ns <= post <= end_ns else end_ns


def relabel_corpus(corpus_dir):
    """Recompute the log-derived fields of a finished corpus from its saved *.main.log files: lidds_log,
    attack_ok, the window end (cut where LID-DS's post-processing starts, keeping the old value as
    end_ns_original) and, for exploit runs, first_malicious_ns from the exact exploit step. labels.jsonl is kept
    as labels.jsonl.orig. Pids are left alone: they only matter inside the (now possibly shorter) window."""
    path = os.path.join(corpus_dir, "labels.jsonl")
    with open(path) as f:
        rows = [json.loads(line) for line in f if line.strip()]
    if not os.path.exists(path + ".orig"):
        shutil.copy(path, path + ".orig")
    changed = 0
    for r in rows:
        rep_no = int(r["execution_id"].rsplit("-", 1)[1])
        log = os.path.join(corpus_dir, f"{r['lidds_scenario']}_{r['mode']}_{rep_no}.main.log")
        facts = scan_main_log(log)
        if facts is None:
            continue
        r["lidds_log"] = facts
        r["attack_ok"] = attack_ok(r["mode"], r.get("timed_out"), facts)
        new_end = end_after_recording(r["start_ns"], r["end_ns"], facts)
        if new_end != r["end_ns"]:
            r.setdefault("end_ns_original", r["end_ns"])
            r["end_ns"] = new_end
        if r["mode"] == "exploit":
            step = parse_exploit_step_ns(log)
            if step is not None and r["start_ns"] <= step <= r["end_ns"]:
                r["first_malicious_ns"], r["first_malicious_source"] = step, "lidds_exploit_step_log"
        changed += 1
    with open(path, "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    return changed, len(rows)


def label_record(run_id, scenario, mode, rep, seed, host, runner_pid, start_ns, end_ns,
                 containers, pids_by_role, exit_code, timed_out, exploit_step_ns=None, log_facts=None):
    """One labels.jsonl record, in runner.py's schema plus LID-DS fields.

    exploit_step_ns is the exact moment of the exploit's first step from LID-DS's own log. When it falls
    inside the execution window it is the attack start; otherwise the exploit container's start (an earlier
    upper bound, tens of seconds before the exploit acts) is used."""
    exploit_starts = [c["started_ns"] for c in containers if c["role"] == "exploit" and c.get("started_ns")]
    container_start = min(exploit_starts) if exploit_starts else None
    if mode == "exploit" and exploit_step_ns is not None and start_ns <= exploit_step_ns <= end_ns:
        first_mal, first_mal_src = exploit_step_ns, "lidds_exploit_step_log"
    elif mode == "exploit":
        first_mal, first_mal_src = container_start, "exploit_container_start"
    else:
        first_mal, first_mal_src = None, None
    victim = sorted(pids_by_role.get("victim", ()))
    # root_pid is the victim container's init process, NOT the runner's own
    # process: labeling.expand_pids adds every descendant of root_pid, and the
    # runner's descendants are LID-DS's framework (docker CLI, sysdig), not the victim.
    victim_inits = [c["host_pid"] for c in containers if c["role"] == "victim" and c.get("host_pid")]
    root_pid = victim_inits[0] if victim_inits else (victim[0] if victim else -1)
    return {
        "execution_id": f"{run_id}-lidds-{scenario}-{mode}-{rep:03d}",
        "scenario": f"lidds_{scenario}_{mode}",
        "family": f"lidds_{scenario}",
        "kind": MODES[mode],
        "source": "lidds",
        "lidds_scenario": scenario,
        "mode": mode,
        "seed": seed,
        "host": host,
        "root_pid": root_pid,
        "runner_pid": runner_pid,
        "pids": victim,
        "pids_by_role": {r: sorted(p) for r, p in pids_by_role.items()},
        "victim_found": bool(victim),
        "containers": containers,
        "start_ns": start_ns,
        "end_ns": end_ns,
        "first_malicious_ns": first_mal,
        "first_malicious_source": first_mal_src,
        "exploit_container_start_ns": container_start if mode == "exploit" else None,
        "lidds_log": log_facts,
        "attack_ok": attack_ok(mode, timed_out, log_facts),
        "exit_code": exit_code,
        "timed_out": timed_out,
    }


# ----------------------------------------------------------------------------- live watchers

def docker(args, timeout=10):
    try:
        r = subprocess.run(["sudo", "-n", "docker", *args], capture_output=True, text=True, timeout=timeout)
        return r.stdout if r.returncode == 0 else ""
    except Exception:  # noqa: BLE001
        return ""


def infer_victim(containers):
    """Public-image victims (vulhub/mysql, vulhub/couchdb, juice-shop) carry no 'victim|server|target' in their
    name or image, so classify_role leaves them 'unknown'. If no container was recognised as the victim and
    exactly one is still unknown (normal clients, the exploit and the tcpdump sidecar are all recognised),
    that one is the victim. An explicit --victim-match or an ambiguous case is never overridden."""
    if any(c["role"] == "victim" for c in containers.values()):
        return
    unknown = [c for c in containers.values() if c["role"] == "unknown"]
    if len(unknown) == 1:
        unknown[0]["role"] = "victim"


class ContainerWatcher(threading.Thread):
    """Records every container that appears during one execution (ignoring those
    running before it started) and the host pids inside each, by role."""

    def __init__(self, preexisting, victim_match=None):
        super().__init__(daemon=True)
        self.pre = set(preexisting)
        self.victim_match = victim_match
        self.containers = {}          # id -> record
        self.pids_by_cid = {}         # container id -> set of host pids
        self._halt = threading.Event()

    @property
    def pids_by_role(self):
        """role -> host pids, derived from the per-container sets so that a role assigned late (infer_victim)
        covers the pids seen from the container's first poll on."""
        out = {}
        for cid, c in self.containers.items():
            out.setdefault(c["role"], set()).update(self.pids_by_cid.get(cid, ()))
        return out

    def _refresh(self):
        for c in parse_docker_ps(docker(["ps", "--no-trunc", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}"])):
            if c["id"] in self.pre:
                continue
            if c["id"] not in self.containers:
                info = docker(["inspect", "-f", "{{.State.Pid}}\t{{.State.StartedAt}}", c["id"]]).strip().split("\t")
                c["role"] = classify_role(c["name"], c["image"], self.victim_match)
                c["host_pid"] = int(info[0]) if info and info[0].isdigit() else None
                c["started_ns"] = parse_started_at(info[1]) if len(info) > 1 else None
                self.containers[c["id"]] = c
        for cid, c in self.containers.items():
            pids = pids_in_container(cid)
            if c.get("host_pid"):
                pids.add(c["host_pid"])
            self.pids_by_cid.setdefault(cid, set()).update(pids)
        infer_victim(self.containers)

    def run(self):
        while not self._halt.is_set():
            self._refresh()
            time.sleep(POLL_S)

    def stop(self):
        self._halt.set()
        self.join(timeout=5)
        self._refresh()


def stop_new_containers(watcher):
    """Stop only containers this execution started (never anything pre-existing)."""
    for cid in watcher.containers:
        docker(["stop", "-t", "5", cid], timeout=30)


# ----------------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--lidds", help="path to the LID-DS checkout (required unless --relabel)")
    ap.add_argument("--relabel", metavar="CORPUS_DIR",
                    help="recompute lidds_log, attack_ok, the window end and the attack start of a finished corpus "
                         "from its saved *.main.log files, then exit")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--ack-isolated", action="store_true",
                    help="I confirm this is an isolated lab VM with no route to other networks")
    ap.add_argument("--scenarios", default="all")
    ap.add_argument("--modes", default="normal,exploit")
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--normal-seconds", type=int, default=60)
    ap.add_argument("--python", default="python3.7", help="interpreter LID-DS was installed into")
    ap.add_argument("--cmd-template", default=DEFAULT_TEMPLATE)
    ap.add_argument("--victim-match", default=None, help="regex on container name/image marking the victim")
    ap.add_argument("--gap", type=float, default=10.0, help="seconds between executions")
    ap.add_argument("--timeout", type=float, default=900.0, help="per-execution hard limit")
    ap.add_argument("--out", default="corpus")
    ap.add_argument("--socket", default="/run/kb/kba.sock")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--allow-containment", action="store_true",
                    help="record even though kbd applies automatic containment (labelled in the manifest)")
    ap.add_argument("--allow-partial-exit-state", action="store_true",
                    help="record even though the sensor does not publish exit snapshots for every process "
                         "(KB_SENSOR_EXIT_STATE != all); the manifest says which mode was in effect")
    ap.add_argument("--allow-no-bytes-sent", action="store_true",
                    help="record even though the sensor is not counting bytes sent (KB_BYTES_SENT=1 missing); "
                         "bytes_sent_kib is then absent from the whole corpus")
    a = ap.parse_args()
    if a.relabel:
        done, total = relabel_corpus(a.relabel)
        print(f"relabelled {done} of {total} executions in {a.relabel}")
        return 0
    if not a.lidds:
        ap.error("--lidds is required")

    available = list_scenarios(a.lidds)
    if a.list:
        for s in available:
            print(s)
        return 0
    if not available:
        print(f"no LID-DS scenarios found under {a.lidds}/scenarios", file=sys.stderr)
        return 2
    names = available if a.scenarios == "all" else a.scenarios.split(",")
    unknown = [n for n in names if n not in available]
    modes = a.modes.split(",")
    bad_modes = [m for m in modes if m not in MODES]
    if unknown or bad_modes:
        print(f"unknown scenarios {unknown} or modes {bad_modes}", file=sys.stderr)
        return 2
    plan = build_plan(names, modes, a.repeats, a.seed)
    print(f"{len(plan)} executions")
    if a.dry_run:
        for s, m, i, sd in plan:
            print(f"  {s} {m} #{i} seed={sd}: {' '.join(command_for(a.cmd_template, a.python, m, a.normal_seconds))}")
        return 0

    if not a.ack_isolated:
        print("refusing to run: pass --ack-isolated to confirm this is an isolated lab VM", file=sys.stderr)
        return 2
    if os.geteuid() == 0:
        print("refusing to run as root: run as an ordinary user in the kb group with passwordless sudo "
              "for docker and the LID-DS interpreter", file=sys.stderr)
        return 2
    if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode != 0:
        print("refusing to run: `sudo -n` needs a password; LID-DS needs root for Docker and Sysdig", file=sys.stderr)
        return 2
    observe_only = runner.kbd_observe_only()
    if observe_only is not True and not a.allow_containment:
        print("refusing to run: kbd is not in observe-only mode (KB_OBSERVE_ONLY=1); see runner.py's "
              "message for how to set it, or pass --allow-containment", file=sys.stderr)
        return 2
    exit_state = runner.sensor_exit_state()
    if exit_state != "all" and not a.allow_partial_exit_state:
        print("refusing to run: the sensor's KB_SENSOR_EXIT_STATE is "
              + (repr(exit_state) if exit_state else "unknown") + ", not 'all'. In the default mode the sensor "
              "drops the final state of benign low-score processes, so short-lived processes (a one-second "
              "shell an exploit spawns) can be missing and the corpus is not comparable with runs captured "
              "with 'all'. Set it for the capture (and remove it afterwards):\n"
              "    sudo systemctl edit kb-sensor     # [Service]  Environment=KB_SENSOR_EXIT_STATE=all\n"
              "    sudo systemctl restart kb-sensor\n"
              "or pass --allow-partial-exit-state to record anyway.", file=sys.stderr)
        return 2
    bytes_sent = runner.sensor_bytes_sent()
    if bytes_sent is not True and not a.allow_no_bytes_sent:
        print("refusing to run: the sensor is not counting bytes sent"
              + (" (could not determine it)" if bytes_sent is None else "") + ". The byte-counting hook is off "
              "by default (KB_BYTES_SENT=1 loads it); without it the corpus has no bytes_sent_kib, the signal "
              "that separates a real transfer from none. Set it for the capture (and remove it afterwards):\n"
              "    sudo systemctl edit kb-sensor     # [Service]  Environment=KB_BYTES_SENT=1\n"
              "    sudo systemctl restart kb-sensor\n"
              "or pass --allow-no-bytes-sent to record without it.", file=sys.stderr)
        return 2

    from capture import Capture
    run_id = time.strftime("%Y%m%dT%H%M%S")
    root = os.path.join(a.out, run_id)
    os.makedirs(root)
    events_path = os.path.join(root, "events.jsonl")
    cap = Capture(events_path, a.socket)
    try:
        cap.start()
    except RuntimeError as e:
        print(f"refusing to run: {e}", file=sys.stderr)
        shutil.rmtree(root, ignore_errors=True)
        return 2

    manifest = {
        "run_id": run_id, "source": "lidds", "host": platform.node(), "kernel": platform.release(),
        "package": runner.sh(["dpkg-query", "-W", "-f=${Version}", "kernel-borderlands"])
                   or runner.sh(["pacman", "-Q", "kernel-borderlands"]),
        "feature_schema": runner.SCHEMA_VERSION, "seed": a.seed, "repeats": a.repeats,
        "scenarios": names, "modes": modes, "normal_seconds": a.normal_seconds,
        "cmd_template": a.cmd_template, "python": a.python,
        "lidds_path": os.path.abspath(a.lidds),
        "lidds_revision": runner.sh(["git", "-C", a.lidds, "rev-parse", "HEAD"]),
        "docker_version": docker(["version", "--format", "{{.Server.Version}}"]).strip(),
        "kbd_stats_before": runner.kbd_stats(a.socket),
        "containment_active": observe_only is not True,
        "sensor_exit_state": exit_state,
        "sensor_bytes_sent": bytes_sent,
        "started_wall_ns": time.time_ns(),
    }
    executions = []
    try:
        for n, (scenario, mode, rep, seed) in enumerate(plan):
            cmd = command_for(a.cmd_template, a.python, mode, a.normal_seconds)
            print(f"[{n + 1}/{len(plan)}] {scenario} {mode} #{rep}", flush=True)
            pre = {c["id"] for c in parse_docker_ps(docker(["ps", "--no-trunc", "--format",
                                                             "{{.ID}}\t{{.Names}}\t{{.Image}}"]))}
            watcher = ContainerWatcher(pre, a.victim_match)
            watcher.start()
            start_ns = time.time_ns()
            # LID-DS's own output goes to a per-execution log next to the corpus: a hang (for example a
            # runtime `docker pull` that cannot work on an isolated VM) is otherwise impossible to diagnose.
            main_log = os.path.join(root, f"{scenario}_{mode}_{rep}.main.log")
            with open(main_log, "w") as logf:
                proc = subprocess.Popen(cmd, cwd=os.path.join(a.lidds, "scenarios", scenario),
                                        start_new_session=True, stdout=logf, stderr=subprocess.STDOUT)
            timed_out = False
            try:
                proc.wait(timeout=a.timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                print(f"  timed out after {a.timeout:.0f}s; killing the process group (see {main_log})",
                      file=sys.stderr, flush=True)
                # `--` is required: without it kill reads -<pgid> as an option and kills nothing,
                # and proc.wait() below then blocks forever.
                subprocess.run(["sudo", "-n", "kill", "-9", "--", f"-{proc.pid}"], capture_output=True)
                proc.wait()
            end_ns = time.time_ns()
            facts = scan_main_log(main_log)
            end_ns = end_after_recording(start_ns, end_ns, facts)
            time.sleep(1.0)
            watcher.stop()
            stop_new_containers(watcher)
            rec = label_record(run_id, scenario, mode, rep, seed, manifest["host"], proc.pid, start_ns, end_ns,
                               sorted(watcher.containers.values(), key=lambda c: c.get("started_ns") or 0),
                               watcher.pids_by_role, proc.returncode, timed_out,
                               exploit_step_ns=parse_exploit_step_ns(main_log) if mode == "exploit" else None,
                               log_facts=facts)
            if rec["attack_ok"] is False:
                print(f"  NOTE: this exploit execution did not run to completion (see {main_log}); "
                      f"labels.jsonl marks attack_ok=false, so analysis can leave it out", file=sys.stderr, flush=True)
            if not rec["victim_found"]:
                print(f"  WARNING: no victim container identified for {scenario}; "
                      f"containers seen: {[c['name'] for c in rec['containers']]} (use --victim-match)",
                      file=sys.stderr)
            executions.append(rec)
            time.sleep(a.gap)
    finally:
        time.sleep(2.0)
        cap.stop()
        manifest.update(finished_wall_ns=time.time_ns(), events_captured=cap.count,
                        stream_gaps=cap.gaps, kbd_stats_after=runner.kbd_stats(a.socket))
        entries = runner.audit_entries(a.socket)
        manifest["audit_export_ok"] = entries is not None
        import labeling
        captured = labeling.load_jsonl(events_path)
        with open(os.path.join(root, "labels.jsonl"), "w") as f:
            for i, ex in enumerate(executions):
                ex = labeling.expand_pids(ex, captured)
                ex["pids"] = [p for p in ex["pids"] if p > 0]
                executions[i] = ex
                ex["kbd_audit"] = runner.audit_for_execution(entries, ex)
                f.write(json.dumps(ex) + "\n")
        with open(os.path.join(root, "manifest.json"), "w") as f:
            json.dump(manifest, f, indent=1)
    missing = sum(1 for e in executions if not e["victim_found"])
    print(f"done: {root}  ({cap.count} events, {cap.gaps} stream gaps, {len(executions)} executions, "
          f"{missing} without an identified victim)")
    if cap.count == 0:
        print("ERROR: no events were captured; this corpus is unusable", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
