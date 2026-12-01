#!/usr/bin/env python3
"""
Score a LID-DS corpus the way docs/development/detection-evaluation-protocol.md section 10 pre-registers it.

Per (scenario, mode), counting only valid executions (exploit runs with attack_ok true; every normal run):
  a  executions with at least one EXFIL_CHAIN_SUSPECTED audit entry
  b  executions with at least one audit entry that is not a zone transition, an observe-only "would" line or a
     first-sight deferral (any other alert type that writes an audit row)
  c  executions whose victim-family processes reached SUSPICIOUS, and BORDERLANDS (highest zone)
  d  executions with an OBSERVE_ONLY_WOULD_* (or applied containment) audit entry on the victim family
  normal runs also: BORDERLANDS entries per run-hour

k of n is shown with a 95 % Wilson interval. Exploit executions that are not valid are listed, never scored.
The victim family is the label's `pids`; audit entries are the label's own `kbd_audit` (already windowed by the runner).
Descriptive only: a zone here is the sensor's rule state, not a score threshold.

    python3 lidds_score.py ROOT [ROOT ...]          # ROOT contains **/labels.jsonl
"""
import collections
import glob
import json
import math
import re
import sys

PID = re.compile(r"pid=(\d+)")
ZONE_ONLY = ("ZONE_", "OBSERVE_ONLY_WOULD_", "FIRST_SIGHT_CONTAINMENT_DEFERRED")


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def fmt(k, n):
    lo, hi = wilson(k, n)
    return "%d/%d [%.0f-%.0f%%]" % (k, n, 100 * lo, 100 * hi)


def classify(rec):
    """Return dict of booleans for one execution."""
    pids = set(rec.get("pids") or [])
    out = {"exfil": False, "other_alert": False, "susp": False, "bord": False, "would": False}
    for a in rec.get("kbd_audit") or []:
        m = PID.search(a.get("subject", ""))
        act = a.get("action", "")
        mine = bool(m and int(m.group(1)) in pids)
        if act == "EXFIL_CHAIN_SUSPECTED" and (mine or not m):
            out["exfil"] = True
        elif not act.startswith(ZONE_ONLY) and act != "EXFIL_CHAIN_SUSPECTED":
            out["other_alert"] = True
        if not mine:
            continue
        if act.endswith("_TO_SUSPICIOUS"):
            out["susp"] = True
        if act.endswith("_TO_BORDERLANDS"):
            out["bord"] = True
        if act.startswith("OBSERVE_ONLY_WOULD_") or act.startswith("CONTAINMENT_APPLIED"):
            out["would"] = True
    out["susp"] = out["susp"] or out["bord"]
    return out


def score(roots):
    rows = collections.defaultdict(lambda: collections.Counter())
    hours = collections.defaultdict(float)
    bord_events = collections.Counter()
    invalid = collections.Counter()
    for root in roots:
        for p in sorted(glob.glob(root + "/**/labels.jsonl", recursive=True)):
            if "aborted" in p or "sll2" in p or p.endswith(".orig"):
                continue
            for line in open(p):
                if not line.strip():
                    continue
                r = json.loads(line)
                scen, mode = r.get("lidds_scenario") or r.get("scenario"), r.get("mode") or r.get("kind")
                if mode == "exploit" and r.get("attack_ok") is not True:
                    invalid[scen] += 1
                    continue
                c = classify(r)
                e = rows[(scen, mode)]
                e["n"] += 1
                for k in ("exfil", "other_alert", "susp", "bord", "would"):
                    e[k] += int(c[k])
                if mode == "normal":
                    hours[scen] += max(0, r["end_ns"] - r["start_ns"]) / 3.6e12
                    bord_events[scen] += sum(1 for a in r.get("kbd_audit") or []
                                             if a.get("action", "").endswith("_TO_BORDERLANDS")
                                             and (m := PID.search(a.get("subject", ""))) and int(m.group(1)) in set(r.get("pids") or []))
    return rows, hours, bord_events, invalid


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    rows, hours, bord_events, invalid = score(argv[1:])
    print("%-22s %-8s %-16s %-16s %-16s %-16s %-16s %s" %
          ("scenario", "mode", "a exfil_chain", "b other alert", "c >=SUSPICIOUS", "c BORDERLANDS", "d would-contain", "normal BORDERLANDS/h"))
    tot = collections.defaultdict(collections.Counter)
    for (scen, mode) in sorted(rows, key=lambda x: (x[1], x[0])):
        e = rows[(scen, mode)]
        n = e["n"]
        extra = ""
        if mode == "normal" and hours[scen] > 0:
            extra = "%.1f (%d entries, %.2f h)" % (bord_events[scen] / hours[scen], bord_events[scen], hours[scen])
        print("%-22s %-8s %-16s %-16s %-16s %-16s %-16s %s" % (scen, mode, fmt(e["exfil"], n), fmt(e["other_alert"], n),
              fmt(e["susp"], n), fmt(e["bord"], n), fmt(e["would"], n), extra))
        for k in ("n", "exfil", "other_alert", "susp", "bord", "would"):
            tot[mode][k] += e[k]
    print()
    for mode in sorted(tot):
        t = tot[mode]
        print("ALL %-8s a %s | b %s | >=SUSP %s | BORD %s | would %s" % (
            mode, fmt(t["exfil"], t["n"]), fmt(t["other_alert"], t["n"]), fmt(t["susp"], t["n"]), fmt(t["bord"], t["n"]),
            fmt(t["would"], t["n"])))
    if invalid:
        print("\nexploit executions NOT scored (attack_ok not true): " + ", ".join("%s x%d" % kv for kv in sorted(invalid.items())))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
