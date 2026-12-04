#!/usr/bin/env python3
"""What did KB score inside the victim container, per LID-DS execution?  (pilot, descriptive only)

For every execution in every corpus under ROOT: the victim-container process family (labels `pids`) inside the
execution window [start_ns, end_ns], from the process_state events: how many processes, the highest zone each
reached, the highest composite score, and for exploit runs how long after the exact exploit step (labels
`first_malicious_ns`) the first SUSPICIOUS-or-higher / BORDERLANDS event of that family appeared.
Only exploit executions with attack_ok=true are treated as attacks."""
import collections
import glob
import json
import sys

ROOT = sys.argv[1]
RANK = {"SAFE": 0, "OBSERVED": 1, "SUSPICIOUS": 2, "BORDERLANDS": 3}
NAME = {v: k for k, v in RANK.items()}


def load(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def zone(e):
    return RANK.get(e.get("metadata", {}).get("zone"), -1)


rows = []
for lab in sorted(glob.glob(ROOT + "/**/labels.jsonl", recursive=True)):
    if "aborted" in lab or "sll2" in lab:
        continue
    corpus = lab[: -len("/labels.jsonl")]
    events = load(corpus + "/events.jsonl")
    by_pid = collections.defaultdict(list)
    for e in events:
        by_pid[e["pid"]].append(e)
    for r in load(lab):
        if r["mode"] == "exploit" and r.get("attack_ok") is not True:
            continue
        pids = set(r["pids"])
        s, t = r["start_ns"], r["end_ns"]
        fam = [e for p in pids for e in by_pid.get(p, []) if s <= e["recv_ns"] <= t]
        best = {}
        for e in fam:
            b = best.get(e["pid"])
            c = float(e["metadata"].get("composite", 0) or 0)
            if b is None or (zone(e), c) > (b[0], b[1]):
                best[e["pid"]] = (zone(e), c, e["comm"])
        fm = r.get("first_malicious_ns")
        first_sus = first_bl = None
        if fm:
            after = [e for e in fam if e["recv_ns"] >= fm]
            sus = [e["recv_ns"] for e in after if zone(e) >= 2]
            bl = [e["recv_ns"] for e in after if zone(e) >= 3]
            first_sus = (min(sus) - fm) / 1e9 if sus else None
            first_bl = (min(bl) - fm) / 1e9 if bl else None
        new_n = new_s = new_b = 0
        new_first_s = None
        new_names = []
        if fm:
            first_seen = {p: min(e["recv_ns"] for e in by_pid[p] if s <= e["recv_ns"] <= t) for p in best}
            for p, ts in first_seen.items():
                if ts > fm:
                    new_n += 1
                    z = best[p][0]
                    new_s += z >= 2
                    new_b += z >= 3
                    if z >= 2:
                        sus_t = min(e["recv_ns"] for e in by_pid[p] if s <= e["recv_ns"] <= t and zone(e) >= 2)
                        new_first_s = (sus_t - fm) / 1e9 if new_first_s is None else min(new_first_s, (sus_t - fm) / 1e9)
                    new_names.append("%s:%s" % (best[p][2], NAME.get(z, "?")))
        top = sorted(best.values(), key=lambda x: (-x[0], -x[1]))[:3]
        rows.append({
            "scenario": r["lidds_scenario"], "mode": r["mode"], "window": (t - s) / 1e9, "pids": len(pids),
            "seen": len(best), "events": len(fam),
            "n_sus": sum(1 for b in best.values() if b[0] >= 2), "n_bl": sum(1 for b in best.values() if b[0] >= 3),
            "maxz": NAME.get(max((b[0] for b in best.values()), default=-1), "-"),
            "maxc": max((b[1] for b in best.values()), default=0.0), "first_sus": first_sus, "first_bl": first_bl,
            "new_n": new_n, "new_s": new_s, "new_b": new_b, "new_first_s": new_first_s,
            "new_names": ", ".join(sorted(set(new_names))[:5]), "top": ", ".join("%s:%s" % (b[2], NAME.get(b[0], "?")) for b in top)})

rows.sort(key=lambda x: (x["scenario"], x["mode"]))
print("%-22s %-8s %6s %5s %5s %6s %5s %5s %-11s %6s %8s %8s  %s" % (
    "scenario", "mode", "window", "pids", "seen", "events", "n>=S", "n>=B", "max zone", "maxcmp", "1st S+", "1st B", "top victim processes"))
fmt = lambda v: "-" if v is None else "%.1fs" % v
for x in rows:
    print("%-22s %-8s %5.0fs %5d %5d %6d %5d %5d %-11s %6.1f %8s %8s  %s" % (
        x["scenario"], x["mode"], x["window"], x["pids"], x["seen"], x["events"], x["n_sus"], x["n_bl"], x["maxz"],
        x["maxc"], fmt(x["first_sus"]), fmt(x["first_bl"]), x["top"][:60]))


print("\nPROCESSES FIRST SEEN AFTER THE EXACT EXPLOIT STEP (exploit runs only; the attack's own footprint)")
print("%-22s %9s %8s %8s %10s  %s" % ("scenario", "new pids", "n>=S", "n>=B", "1st S+", "new processes (name:best zone)"))
for x in rows:
    if x["mode"] == "exploit":
        print("%-22s %9d %8d %8d %10s  %s" % (x["scenario"], x["new_n"], x["new_s"], x["new_b"], fmt(x["new_first_s"]), x["new_names"][:90]))
