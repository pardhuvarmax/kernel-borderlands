#!/usr/bin/env python3
"""
Tool comparison kit for the attack lab (plan: README.md in this directory).

    compare.py validate                      check the drafts against payloads.SCENARIOS and each other (offline)
    compare.py predict [--tool falco]        which draft rules SHOULD fire for each scenario, from its primitives
    compare.py score --executions E.json [--falco F.jsonl] [--tetragon T.jsonl]
                                             attribute each tool's alerts to lab executions, score recall,
                                             false positives (hard negatives separately) and time to alert

Executions JSON: a list of {execution_id, scenario, start_ns, end_ns, first_malicious_ns, pids: [...]}. `executions_from_run`
builds it from an exported attack-lab run (needs pandas and pyarrow).

Offline only: this file never runs, installs or contacts either tool. The alert formats it reads are the tools' JSON
outputs as documented; `normalize_*` read keys defensively and are tested against hand-written samples, so check them
against real output on the comparison clone before trusting a result.
"""
import argparse
import datetime
import json
import os
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
TRUTH = os.path.join(HERE, "scenario_behaviours.yaml")
FALCO_RULES = os.path.join(HERE, "falco_kblab_rules.yaml")
TETRAGON_DIR = os.path.join(HERE, "tetragon")
GRACE_NS = 3 * 10**9          # an alert up to 3 s after an execution ends still belongs to it (event pipelines lag)


# ----------------------------------------------------------------------------- loading
def load_truth(path=TRUTH):
    with open(path) as f:
        return yaml.safe_load(f)


def load_falco_rules(path=FALCO_RULES):
    with open(path) as f:
        return [d for d in yaml.safe_load(f) if isinstance(d, dict)]


def load_tetragon_policies(directory=TETRAGON_DIR):
    out = []
    for fn in sorted(os.listdir(directory)):
        if fn.endswith(".yaml"):
            with open(os.path.join(directory, fn)) as f:
                out.append((fn, yaml.safe_load(f)))
    return out


# ----------------------------------------------------------------------------- validation
def validate(truth=None, scenario_names=None):
    """Return a list of problems (empty = consistent)."""
    truth = truth or load_truth()
    problems = []
    prims = set(truth["primitives"])
    sc = truth["scenarios"]
    if scenario_names is None:
        sys.path.insert(0, os.path.join(HERE, ".."))
        import payloads  # noqa: E402
        scenario_names = set(payloads.SCENARIOS)
    for name in scenario_names - set(sc):
        problems.append(f"scenario {name} exists in payloads.py but has no ground-truth entry")
    for name in set(sc) - scenario_names:
        problems.append(f"ground truth lists {name}, which payloads.py does not define")
    for name, s in sc.items():
        for p in s["primitives"]:
            if p not in prims:
                problems.append(f"{name}: unknown primitive {p}")
        if s["kind"] == "attack" and not s["expect_alert"]:
            problems.append(f"{name}: an attack must expect an alert")
        if s["kind"] == "benign" and s["expect_alert"]:
            problems.append(f"{name}: a benign scenario must not expect an alert")
        m = s.get("matched_with")
        if m and m not in sc:
            problems.append(f"{name}: matched_with {m} is not a scenario")
        elif m and sc[m]["kind"] == s["kind"]:
            problems.append(f"{name}: matched_with {m} has the same kind")

    falco_names = set()
    for r in load_falco_rules():
        if "rule" not in r:
            continue
        falco_names.add(r["rule"])
        for k in ("desc", "condition", "output", "priority", "tags"):
            if k not in r:
                problems.append(f"falco rule {r['rule']}: missing {k}")
        for t in r.get("tags", []):
            if t.startswith("prim:") and t[5:] not in prims:
                problems.append(f"falco rule {r['rule']}: tag {t} is not a primitive")
    tetra_names = set()
    for fn, p in load_tetragon_policies():
        try:
            name = p["metadata"]["name"]
            assert p["apiVersion"].startswith("cilium.io/") and p["kind"] == "TracingPolicy"
            assert p["spec"]["kprobes"][0]["call"]
        except (KeyError, AssertionError, TypeError, IndexError):
            problems.append(f"tetragon {fn}: not a TracingPolicy with a kprobe call")
            continue
        tetra_names.add(name)
        text = json.dumps(p)
        for forbidden in ("Sigkill", "Override", "NotifyEnforcer", "Signal"):
            if forbidden in text:
                problems.append(f"tetragon {fn}: contains the action {forbidden}; the comparison is observe-only")
    for tool, names in (("falco", falco_names), ("tetragon", tetra_names)):
        for prim, target in truth["tools"][tool].items():
            if prim not in prims:
                problems.append(f"tools.{tool}: unknown primitive {prim}")
            elif target is not None and target not in names:
                problems.append(f"tools.{tool}.{prim} -> {target}: no such rule or policy")
    return problems


# ----------------------------------------------------------------------------- prediction
def predict(truth, tool):
    """For each scenario: the draft rules expected to fire (single-event matches from its primitives) and whether the tool
    is therefore predicted to alert. Primitives the tool cannot express are listed as gaps."""
    tmap = truth["tools"][tool]
    out = {}
    for name, s in truth["scenarios"].items():
        fires = sorted({tmap[p] for p in s["primitives"] if tmap.get(p)})
        gaps = sorted(p for p in s["primitives"] if p in tmap and tmap[p] is None and p not in ("benign_only", "connect_any"))
        out[name] = {"kind": s["kind"], "hard_negative": bool(s.get("hard_negative")), "expect_alert": s["expect_alert"],
                     "predicted_rules": fires, "predicted_alert": bool(fires), "not_expressible": gaps}
    return out


# ----------------------------------------------------------------------------- normalising tool output
def parse_time_ns(s):
    """ISO-8601 with up to nanosecond fraction and a Z or offset suffix -> integer nanoseconds since the epoch."""
    s = s.strip()
    tz = datetime.timezone.utc
    if s.endswith("Z"):
        s = s[:-1]
    elif "+" in s[10:]:
        s, off = s.split("+", 1)
        h, _, m = off.partition(":")
        tz = datetime.timezone(datetime.timedelta(hours=int(h), minutes=int(m or 0)))
    base, _, frac = s.partition(".")
    dt = datetime.datetime.strptime(base, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=tz)
    return int(dt.timestamp()) * 10**9 + int((frac + "000000000")[:9])


def normalize_falco(line):
    """One Falco JSON alert -> {tool, t_ns, pid, name, prims} or None."""
    e = json.loads(line) if isinstance(line, str) else line
    if "rule" not in e or "time" not in e:
        return None
    if e["rule"] == "Falco internal: metrics snapshot":
        return None     # periodic stats, no pid: window attribution would count it as an alert in every execution
    f = e.get("output_fields") or {}
    pid = f.get("proc.pid")
    return {"tool": "falco", "t_ns": parse_time_ns(e["time"]), "pid": int(pid) if pid is not None else None,
            "name": e["rule"], "prims": [t[5:] for t in e.get("tags", []) if t.startswith("prim:")]}


def normalize_tetragon(line):
    """One Tetragon JSON event -> alert dict, or None for events that are not a policy match or a post-filter hit.
    Policy matches (process_kprobe) are alerts. Exec events become alerts only through the post-filters below, because
    Tetragon reports every exec and has no rule language of its own."""
    e = json.loads(line) if isinstance(line, str) else line
    if "time" not in e:
        return None
    t = parse_time_ns(e["time"])
    if "process_kprobe" in e:
        k = e["process_kprobe"]
        pid = (k.get("process") or {}).get("pid")
        name = k.get("policy_name") or k.get("function_name")
        return {"tool": "tetragon", "t_ns": t, "pid": pid, "name": name, "prims": []}
    if "process_exec" in e:
        p = e["process_exec"].get("process") or {}
        prims = tetragon_exec_postfilter(p.get("binary", ""), p.get("arguments", ""))
        if prims:
            return {"tool": "tetragon", "t_ns": t, "pid": p.get("pid"), "name": "postfilter:exec", "prims": prims}
    return None


def tetragon_exec_postfilter(binary, args):
    """The primitives a Tetragon exec event can be turned into without a rule language: this is the post-processing
    the comparison must document, because it is work the operator would have to write on top of the tool."""
    base = os.path.basename(binary)
    prims = []
    if base in ("sudo", "su", "unshare"):
        prims.append("sudo_exec")
    if base == "tar" and any(x in args for x in ("/etc/shadow", "/etc/gshadow", " /etc", "/etc ")):
        prims.append("tar_secrets")
    if binary.startswith(("/tmp/", "/dev/shm/", "/var/tmp/")):
        prims.append("renamed_binary_exec")
    return prims


# ----------------------------------------------------------------------------- attribution and scoring
def attribute(alert, executions):
    """The execution an alert belongs to: its pid is in the execution's process set, else it falls inside the
    execution's window (plus a grace for pipeline lag) and no pid is known. None = background alert."""
    best = None
    for ex in executions:
        in_win = ex["start_ns"] <= alert["t_ns"] <= ex["end_ns"] + GRACE_NS
        if alert["pid"] is not None and alert["pid"] in ex["pids"] and in_win:
            return ex
        if alert["pid"] is None and in_win:
            best = ex
    return best


def score(alerts, executions, truth):
    """Per scenario: executions, how many had at least one attributed alert, time to first alert (ms from the first
    malicious action); and totals for attacks (recall), benign (false positives) and hard negatives separately."""
    sc = truth["scenarios"]
    hits = {}
    for a in alerts:
        ex = attribute(a, executions)
        if ex is not None:
            hits.setdefault(ex["execution_id"], []).append(a)
    per = {}
    for ex in executions:
        s = per.setdefault(ex["scenario"], {"executions": 0, "alerted": 0, "latency_ms": []})
        s["executions"] += 1
        h = sorted(hits.get(ex["execution_id"], []), key=lambda a: a["t_ns"])
        if h:
            s["alerted"] += 1
            if ex.get("first_malicious_ns"):
                s["latency_ms"].append((h[0]["t_ns"] - ex["first_malicious_ns"]) / 1e6)
    tot = {"attack": [0, 0], "benign": [0, 0], "hard_negative": [0, 0]}     # [alerted, executions]
    for name, s in per.items():
        meta = sc[name]
        bucket = "attack" if meta["kind"] == "attack" else ("hard_negative" if meta.get("hard_negative") else "benign")
        tot[bucket][0] += s["alerted"]
        tot[bucket][1] += s["executions"]
    return {"per_scenario": per, "totals": tot,
            "background_alerts": sum(1 for a in alerts if attribute(a, executions) is None)}


def render(result):
    lines = ["| scenario | executions | alerted | median ms to first alert |", "| --- | ---: | ---: | ---: |"]
    for name, s in sorted(result["per_scenario"].items()):
        lat = sorted(s["latency_ms"])
        med = f"{lat[len(lat) // 2]:.1f}" if lat else "-"
        lines.append(f"| {name} | {s['executions']} | {s['alerted']} | {med} |")
    t = result["totals"]
    lines.append("")
    lines.append(f"attack recall {t['attack'][0]}/{t['attack'][1]}; benign flagged {t['benign'][0]}/{t['benign'][1]}; "
                 f"hard negatives flagged {t['hard_negative'][0]}/{t['hard_negative'][1]}; "
                 f"background alerts {result['background_alerts']}")
    return "\n".join(lines)


def executions_from_run(run_dir):
    """Build the executions list from an exported attack-lab run (pandas and pyarrow required)."""
    import pandas as pd
    ex = pd.read_parquet(os.path.join(run_dir, "tables", "executions.parquet"))
    ev = pd.read_parquet(os.path.join(run_dir, "tables", "events.parquet"), columns=["pid", "label_execution_id"])
    pids = ev.dropna(subset=["label_execution_id"]).groupby("label_execution_id").pid.apply(lambda s: sorted(set(int(p) for p in s)))
    out = []
    for _, r in ex.iterrows():
        out.append({"execution_id": r.execution_id, "scenario": r.scenario, "start_ns": int(r.start_ns), "end_ns": int(r.end_ns),
                    "first_malicious_ns": int(r.first_malicious_ns) if r.first_malicious_ns == r.first_malicious_ns else 0,
                    "pids": set(pids.get(r.execution_id, [])) | {int(r.root_pid)}})
    return out


# ----------------------------------------------------------------------------- CLI
def _read_jsonl(path, fn):
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    a = fn(line)
                except (ValueError, KeyError):
                    continue
                if a:
                    out.append(a)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate")
    p = sub.add_parser("predict")
    p.add_argument("--tool", choices=("falco", "tetragon"), default="falco")
    s = sub.add_parser("score")
    s.add_argument("--executions", required=True)
    s.add_argument("--falco")
    s.add_argument("--tetragon")
    a = ap.parse_args()
    truth = load_truth()
    if a.cmd == "validate":
        probs = validate(truth)
        print("\n".join(probs) if probs else "ok: drafts are consistent with payloads.py and each other")
        sys.exit(1 if probs else 0)
    if a.cmd == "predict":
        pr = predict(truth, a.tool)
        print(f"{'scenario':32} {'kind':7} {'HN':3} predicted rules / not expressible")
        for n, r in pr.items():
            print(f"{n:32} {r['kind']:7} {'yes' if r['hard_negative'] else '':3} {', '.join(r['predicted_rules']) or '-'}"
                  + (f"   [gaps: {', '.join(r['not_expressible'])}]" if r["not_expressible"] else ""))
        return
    execs = json.load(open(a.executions))
    for e in execs:
        e["pids"] = set(e["pids"])
    for tool, path, fn in (("falco", a.falco, normalize_falco), ("tetragon", a.tetragon, normalize_tetragon)):
        if path:
            print(f"== {tool}\n{render(score(_read_jsonl(path, fn), execs, truth))}\n")


if __name__ == "__main__":
    main()
