#!/usr/bin/env python3
"""
Per-rule breakdown of the sensor's state transitions for each execution of a corpus.

The sensor already logs every behaviour-engine transition with its rule and chain:

    [BEHAVIOR ENGINE] PID=1234 COMM=java State transition: SUSPICIOUS -> BORDERLANDS (Reason: RWX_MEMORY, Chain: rwx_memory_abuse)

but neither the audit log nor the event feed carries the reason (the 40-byte ZoneTransition frame has no room for it,
and the wire contract is deliberately unchanged), so this tool joins the journal to the corpus by pid and time:

    journalctl -u kb-sensor --since "<start>" --until "<end>" -o short-unix --no-pager > sensor.journal
    python3 rule_trace.py --corpus <run dir> --journal sensor.journal

A transition counts for an execution when its pid is one of that execution's recorded container pids (`pids`) and its
journal time lies inside [start_ns, end_ns]. Host/harness processes are excluded by that pid test. Descriptive only:
the journal is the sensor's own text log, so a rotated or rate-limited journal under-counts (the tool reports the
number of unmatched lines and the journal's time span so that is visible).
"""
import argparse
import collections
import json
import os
import re
import sys

LINE = re.compile(
    r"^(?P<ts>\d+(?:\.\d+)?)\s.*?\[BEHAVIOR ENGINE\] PID=(?P<pid>\d+) COMM=(?P<comm>.*?) "
    r"State transition(?: \((?P<kind>\w+)\))?: (?P<frm>\w+) -> (?P<to>\w+) "
    r"\(Reason: (?P<reason>\w+), Chain: (?P<chain>\S+)\)")


def parse_journal(lines):
    """Yield dicts for each behaviour-engine transition line (journalctl -o short-unix)."""
    for raw in lines:
        m = LINE.match(raw)
        if not m:
            continue
        d = m.groupdict()
        yield {"ts_ns": int(float(d["ts"]) * 1e9), "pid": int(d["pid"]), "comm": d["comm"],
               "from": d["frm"], "to": d["to"], "reason": d["reason"], "chain": d["chain"]}


def load_labels(corpus):
    with open(os.path.join(corpus, "labels.jsonl")) as f:
        return [json.loads(line) for line in f if line.strip()]


def attribute(transitions, records):
    """Return (per-record list of matching transitions, number of transitions matched to no record)."""
    by_pid = collections.defaultdict(list)
    for t in transitions:
        by_pid[t["pid"]].append(t)
    matched = set()
    out = []
    for r in records:
        pids = set(r.get("pids") or [])
        mine = []
        for p in pids:
            for t in by_pid.get(p, ()):
                if r["start_ns"] <= t["ts_ns"] <= r["end_ns"]:
                    mine.append(t)
                    matched.add(id(t))
        out.append(mine)
    return out, sum(1 for t in transitions if id(t) not in matched)


def summarize(records, per_record):
    """{(scenario, mode): {"runs": n, "valid": n, "rules": Counter[(from, to, reason, chain)], "comms": Counter}}"""
    res = {}
    for r, ts in zip(records, per_record):
        if r.get("mode") == "exploit" and r.get("attack_ok") is not True:
            continue
        # LID-DS records carry mode/lidds_scenario; the synthetic runner's carry kind/scenario.
        key = (r.get("lidds_scenario") or r.get("scenario"), r.get("mode") or r.get("kind"))
        e = res.setdefault(key, {"runs": 0, "rules": collections.Counter(), "comms": collections.Counter()})
        e["runs"] += 1
        for t in ts:
            e["rules"][(t["from"], t["to"], t["reason"], t["chain"])] += 1
            e["comms"][(t["comm"], t["reason"])] += 1
    return res


def render(res, top):
    lines = []
    for (scen, mode) in sorted(res):
        e = res[(scen, mode)]
        lines.append("%s %s  (%d runs; counts are per-run averages, total in brackets)" % (scen, mode, e["runs"]))
        for (frm, to, reason, chain), n in e["rules"].most_common(top):
            lines.append("    %7.1f [%5d]  %-11s -> %-11s %-18s %s" % (n / e["runs"], n, frm, to, reason, chain))
        if not e["rules"]:
            lines.append("    (no transitions attributed to this scenario's container pids)")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--corpus", required=True, help="corpus run directory (has labels.jsonl)")
    ap.add_argument("--journal", required=True, help="journalctl -o short-unix export of the sensor unit")
    ap.add_argument("--top", type=int, default=8, help="rows per scenario/mode")
    ap.add_argument("--json", help="also write the full summary to this file")
    a = ap.parse_args(argv)
    records = load_labels(a.corpus)
    with open(a.journal, errors="replace") as f:
        lines = f.readlines()
    transitions = list(parse_journal(lines))
    stamps = [float(m.group(1)) * 1e9 for m in (re.match(r"^(\d+(?:\.\d+)?)\s", ln) for ln in lines) if m]
    if not transitions:
        print("no [BEHAVIOR ENGINE] transition lines in the journal; wrong unit or window?", file=sys.stderr)
        return 2
    per_record, unmatched = attribute(transitions, records)
    res = summarize(records, per_record)
    span = (min(stamps), max(stamps)) if stamps else (0, 0)   # any journal line, not only transitions
    first, last = min(r["start_ns"] for r in records), max(r["end_ns"] for r in records)
    print("journal: %d transitions, %d not attributed to any execution; journal span covers corpus: %s"
          % (len(transitions), unmatched, "yes" if span[0] <= first and span[1] >= last else "NO (under-count)"))
    print(render(res, a.top))
    if a.json:
        with open(a.json, "w") as f:
            json.dump({"%s|%s" % k: {"runs": v["runs"], "rules": {"|".join(r): n for r, n in v["rules"].items()}}
                       for k, v in res.items()}, f, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
