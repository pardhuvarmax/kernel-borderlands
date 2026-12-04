#!/usr/bin/env python3
"""
Pre-registered checks for the JIT-scoping evaluation (docs/development/detection-evaluation-protocol.md section 11),
beyond the k-of-n table that lidds_score.py prints:

  1. which rule produced each BORDERLANDS transition, per scenario and mode (rule attribution from the sensor journal);
  2. scoped coverage: every JIT-runtime process (comm java, ruby, nodejs) of the JIT scenarios has a "[JIT] ... scoped" line;
  3. controls: no "[JIT] ... scoped" line for any process of a control scenario;
  4. lab regression: would-contain counts of the synthetic memory_exploit and process_injection, ON versus OFF.

    python3 jit_eval_report.py BATCH_DIR        # BATCH_DIR holds ON-default6, OFF-default6, ON-sensor.journal, ...
"""
import collections
import glob
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rule_trace as rt  # noqa: E402

JIT_SCEN = {"CVE-2018-3760", "CVE-2019-5418", "CVE-2020-9484", "ZipSlip"}
CONTROL_SCEN = {"CVE-2017-7529", "EPS_CWE-434", "CVE-2012-2122", "CVE-2017-12635_6"}
JIT_COMMS = {"java", "ruby", "nodejs"}
SCOPED = re.compile(r"\[JIT\] PID=(\d+) scoped: exe=(\S+)")


def labels(dirpath):
    out = []
    for p in sorted(glob.glob(os.path.join(dirpath, "*", "labels.jsonl"))):
        for line in open(p):
            if line.strip():
                r = json.loads(line)
                r["_dir"] = os.path.dirname(p)
                out.append(r)
    return out


def comms_by_pid(run_dir):
    c = {}
    p = os.path.join(run_dir, "events.jsonl")
    if os.path.exists(p):
        for line in open(p):
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e.get("event_type") == "process_state" and e.get("comm"):
                c.setdefault(e["pid"], set()).add(e["comm"])
    return c


def main(batch):
    lines = {}
    for cfg in ("ON", "OFF"):
        jp = os.path.join(batch, "%s-sensor.journal" % cfg)
        lines[cfg] = open(jp, errors="replace").readlines() if os.path.exists(jp) else []
    for cfg in ("ON", "OFF"):
        trans = list(rt.parse_journal(lines[cfg]))
        scoped = {int(m.group(1)): m.group(2) for m in (SCOPED.search(l) for l in lines[cfg]) if m}
        recs = []
        for g in ("default6", "mysql", "couchdb"):
            recs += labels(os.path.join(batch, "%s-%s" % (cfg, g)))
        print("=" * 30, cfg, "primary arm (no-tty): BORDERLANDS transitions by rule", "=" * 30)
        bord = collections.defaultdict(lambda: collections.Counter())
        nonmem_runs = collections.defaultdict(int)
        valid = collections.Counter()
        unscoped_jit = []
        scoped_ctrl = []
        scoped_n = collections.Counter()
        for r in recs:
            scen, mode = r["lidds_scenario"], r["mode"]
            if mode == "exploit" and r.get("attack_ok") is not True:
                continue
            valid[(scen, mode)] += 1
            pids = set(r.get("pids") or [])
            chains = set()
            for t in trans:
                if t["pid"] in pids and r["start_ns"] <= t["ts_ns"] <= r["end_ns"] and t["to"] == "BORDERLANDS":
                    bord[(scen, mode)][t["chain"]] += 1
                    chains.add(t["chain"])
            if chains - {"rwx_memory_abuse"}:
                nonmem_runs[(scen, mode)] += 1
            comms = comms_by_pid(r["_dir"])
            for p in pids:
                if comms.get(p, set()) & JIT_COMMS and scen in JIT_SCEN:
                    if p in scoped:
                        scoped_n[scen] += 1
                    else:
                        unscoped_jit.append((scen, mode, p, sorted(comms[p])))
                if p in scoped and scen in CONTROL_SCEN:
                    scoped_ctrl.append((scen, mode, p, scoped[p]))
        for key in sorted(valid, key=lambda k: (k[1], k[0])):
            n = valid[key]
            print("%-18s %-8s n=%d  runs with a non-memory BORDERLANDS rule: %d  chains: %s" % (
                key[0], key[1], n, nonmem_runs[key], dict(bord[key]) or "none"))
        if cfg == "ON":
            print("\nscoped JIT processes per scenario:", dict(scoped_n))
            print("JIT-comm processes of the JIT scenarios WITHOUT a scoped line: %d" % len(unscoped_jit))
            for x in unscoped_jit[:10]:
                print("   ", x)
            print("control-scenario processes with a scoped line (expected 0): %d" % len(scoped_ctrl))
            for x in scoped_ctrl[:10]:
                print("   ", x)
        print()

    print("=" * 30, "lab regression (synthetic, python not declared): would-contain / runs", "=" * 30)
    for cfg in ("ON", "OFF"):
        recs = labels(os.path.join(batch, "%s-synthetic" % cfg))
        by = collections.defaultdict(lambda: [0, 0, 0])
        for r in recs:
            scen = r.get("scenario") or r.get("lidds_scenario")
            audit = r.get("kbd_audit") or []
            would = any(a.get("action", "").startswith("OBSERVE_ONLY_WOULD_") for a in audit)
            bord = any(a.get("action", "").endswith("_TO_BORDERLANDS") for a in audit)
            by[scen][0] += 1
            by[scen][1] += int(would)
            by[scen][2] += int(bord)
        for scen in sorted(by):
            n, w, b = by[scen]
            print("%-4s %-18s runs=%d  would-contain=%d  reached BORDERLANDS=%d" % (cfg, scen, n, w, b))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    main(sys.argv[1])
