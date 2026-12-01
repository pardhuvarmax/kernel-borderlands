#!/usr/bin/env python3
"""Run attack-lab scenarios with NO KB stack, for the tool-alone comparison runs (Falco, Tetragon).

runner.py needs kbd's event feed and refuses to start without it; here a different tool records the events, so this
driver only runs the payloads and writes the ground truth that `compare.py score --executions` reads:

    <out>/<run_id>/executions.json   one record per execution: scenario, root pid, every pid the tree watcher saw,
                                     wall-clock window, first malicious action time
    <out>/<run_id>/actions/<id>.jsonl   the payload's own action log
    <out>/<run_id>/manifest.json     host, kernel, seed, plan, start/end

Same plan, seeds and payloads as runner.py (it imports them), so a run is comparable with the KB corpora.
Short-lived children the 50 ms poll misses are not in `pids`, and compare.attribute counts an alert whose pid is not
in the tree as background (the window match applies only to alerts without a pid), so such misses can LOWER a tool's
recall. runner.py repairs this with kbd's events (labeling.expand_pids); here there is no such feed. Say so in any report.

THIS RUNS REAL SIMULATED ATTACK BEHAVIOUR (loopback only, no exploits). Isolated lab VM only (--ack-isolated).
Run as an ordinary user; payloads use `sudo -n` where they need privilege.
"""
import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, LAB)
from payloads import GROUPS, SCENARIOS  # noqa: E402
from runner import TreeWatcher, build_plan, first_malicious_ns, lab_infra_pids  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ack-isolated", action="store_true", help="I confirm this is an isolated lab VM")
    ap.add_argument("--scenarios", default="all", help="comma-separated names, or a group from payloads.GROUPS")
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--gap", type=float, default=2.0)
    ap.add_argument("--timeout", type=float, default=120.0)
    ap.add_argument("--out", default="tool-runs")
    ap.add_argument("--label", default="", help="free text recorded in the manifest, e.g. 'F0 falco stock'")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()

    names = list(GROUPS[a.scenarios]) if a.scenarios in GROUPS else a.scenarios.split(",")
    unknown = [n for n in names if n not in SCENARIOS]
    if unknown:
        print(f"unknown scenarios: {unknown}", file=sys.stderr)
        return 2
    plan = build_plan(names, a.repeats, a.seed)
    est = sum(SCENARIOS[n][3] + a.gap + 1 for n, _, _ in plan)
    print(f"{len(plan)} executions, ~{est / 60:.1f} min")
    if a.dry_run:
        for n, i, s in plan:
            print(f"  {n} #{i} seed={s}")
        return 0
    if not a.ack_isolated:
        print("refusing to run: pass --ack-isolated to confirm this is an isolated lab VM", file=sys.stderr)
        return 2
    if os.geteuid() == 0:
        print("refusing to run as root: run as an ordinary user (payloads use `sudo -n` where needed)", file=sys.stderr)
        return 2

    run_id = time.strftime("%Y%m%dT%H%M%S")
    root = os.path.join(a.out, run_id)
    os.makedirs(os.path.join(root, "actions"))
    manifest = {"run_id": run_id, "label": a.label, "host": platform.node(), "kernel": platform.release(),
                "seed": a.seed, "repeats": a.repeats, "scenarios": names, "lab_infra_pids": lab_infra_pids(),
                "started_wall_ns": time.time_ns()}
    executions = []
    scratch = tempfile.mkdtemp(prefix="kblab-")
    try:
        for n, (name, rep, seed) in enumerate(plan):
            kind, family, _, _ = SCENARIOS[name]
            exec_id = f"{run_id}-{name}-{rep:03d}"
            actions = os.path.join(root, "actions", f"{exec_id}.jsonl")
            wd = os.path.join(scratch, exec_id)
            print(f"[{n + 1}/{len(plan)}] {exec_id} ({kind})", flush=True)
            start_ns = time.time_ns()
            proc = subprocess.Popen(
                [sys.executable, os.path.join(LAB, "payloads.py"), name, "--workdir", wd, "--actions", actions,
                 "--seed", str(seed)],
                start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            watcher = TreeWatcher(proc.pid)
            watcher.start()
            timed_out = False
            try:
                proc.wait(timeout=a.timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                os.killpg(proc.pid, 9)
                proc.wait()
            end_ns = time.time_ns()
            time.sleep(1.0)
            watcher.stop()
            executions.append({
                "execution_id": exec_id, "scenario": name, "family": family, "kind": kind, "seed": seed,
                "host": manifest["host"], "root_pid": proc.pid, "pids": sorted(watcher.pids),
                "start_ns": start_ns, "end_ns": end_ns, "first_malicious_ns": first_malicious_ns(actions),
                "exit_code": proc.returncode, "timed_out": timed_out})
            shutil.rmtree(wd, ignore_errors=True)
            time.sleep(a.gap)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
        manifest["finished_wall_ns"] = time.time_ns()
        with open(os.path.join(root, "executions.json"), "w") as f:
            json.dump(executions, f)
        with open(os.path.join(root, "manifest.json"), "w") as f:
            json.dump(manifest, f, indent=1)
    print(f"done: {root} ({len(executions)} executions)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
