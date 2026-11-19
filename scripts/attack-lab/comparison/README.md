# Tool comparison: KB against Falco and Tetragon on the attack-lab scenarios

**Status: plan and offline kit. Nothing here has been run against Falco or Tetragon.** The rules and policies are drafts
written from the tools' documentation; the first task on the comparison clone is to validate them with the tools
themselves.

## Why

The attack-lab baselines show where KB's detection is stuck: hard negatives (backups, credential audits and privileged
administration read secrets and then use the network), and a beacon indistinguishable from its heartbeat. Open-source
tools are tackling the same problem space with different designs. Running them on the same scenarios tells us which of
KB's gaps are real, which are inherent to behaviour-only detection, and which borrowed ideas (identity-scoped exceptions,
in-kernel filtering, drop metrics, learning mode) would pay off before we build them.

It is a comparison of **designs and defaults on one lab workload**, not a verdict on the tools: they are built for other
settings (containers, Kubernetes, cloud) and tuned by their operators.

## What is in this directory

| File | Role |
| --- | --- |
| `scenario_behaviours.yaml` | Ground truth for all 30 scenarios: observable primitives, whether an alert is expected, hard-negative and matched-pair links, and which draft rule or policy covers each primitive (`null` = not expressible) |
| `falco_kblab_rules.yaml` | Draft custom Falco rules, one per primitive; detect-only; tagged `prim:<primitive>` |
| `tetragon/*.yaml` | Draft TracingPolicies (observe-only; no Sigkill, no Override; `compare.py validate` rejects any action) |
| `compare.py` | `validate` (drafts against `payloads.py`), `predict` (which rules should fire, from primitives), `score` (attribute alerts to executions, recall, false positives, time to alert) |
| `tests/test_comparison.py` | 8 offline tests, no tools needed |

## Hypotheses (predicted before measuring)

From `compare.py predict` on the drafts (a prediction is a hypothesis, the measurement may differ):

1. **Single-event Falco rules alert on 12 of 14 attacks and miss both beacons** (`c2_beacon_real`,
   `c2_beacon_via_known_host_real`): "connects at a fixed interval" is a window, which Falco rules cannot express.
2. **They also alert on 7 of the 11 hard negatives** (every one that reads a secret: privileged admin, the three
   backups to a local or remote host, the two credential audits, the new-host backup). Identity-scoped exceptions are what
   would remove these; that is the feature to borrow if the measurement confirms it.
3. **Neither tool separates the matched pairs by behaviour alone**: the pairs are built to look identical, so any gain
   must come from context (provenance, destination identity, baseline), not from a better rule on the same events.
4. **Tetragon, with no rule language, needs post-processing for sequence and argument logic** (`tetragon_exec_postfilter`
   in `compare.py`); the post-processing is itself a cost to report.
5. **Every tool is blind to what its primitives do not cover**: the draft sets have no rule for upload volume, loot files
   or the port sweep; those are recorded as capability gaps, not misses.

## Configurations

| ID | What runs | Purpose |
| --- | --- | --- |
| K | KB as shipped (observe-only) | the reference we already have |
| F0 | Falco with its **stock** ruleset, no custom rules | what the tool does out of the box |
| F1 | Falco with stock + `falco_kblab_rules.yaml` | what it can do with rules written for these primitives |
| T1 | Tetragon with `tetragon/*.yaml` + exec post-filter | same, for Tetragon |

Each tool runs **alone** (not beside KB) for detection runs, so one tool's overhead and hooks cannot affect another's
result; the same scenario sets (the 30 scenarios, 5 repeats, the same seeds as the KB corpora) are replayed for each.
Overhead is measured separately (below).

## Environment and safety

- **A throwaway clone of the lab VM, not the shared `kbvm`** (the other session uses the clone approach already).
  Installing Falco or Tetragon is a state change; it needs the operator's explicit approval and a message to the peer
  sessions before and after.
- Isolated lab network; scenarios are the existing loopback-only, exploit-free ones.
- **Detect/observe only.** No Falco response engine, no Tetragon enforcement actions, no KB containment (KB stays in
  observe-only on K). `compare.py validate` fails if a Tetragon draft contains an action.
- Pin and record versions (tool, driver or eBPF probe, kernel) and the sha256 of every rule and policy file used.
- `kb-checker` stays down; `policy.use_learned` stays off.

## Metrics

Per tool and per scenario, with Wilson 95% intervals and the sample size (5 repeats per scenario is small; pool over
seeds as the baselines do, and say so):

1. **Recall** on the 14 attacks (an execution is detected if at least one alert is attributed to it).
2. **False positives** on the 5 plain benign scenarios, and **separately on the 11 hard negatives**.
3. **Time to first alert** (ms from `first_malicious_ns`; the same VM wall clock for tool and payload, so no clock sync).
4. **Capability gaps**: primitives with no native expression, and how much post-processing was needed.
5. **Overhead**: the C3 harness (`scripts/bench/overhead.py`, modes off and tool-on) and `microbench.c` with each tool
   loaded, plus resident memory and CPU of the tool's processes at idle and under the scenario load.
6. **Loss accounting**: each tool's own drop or lost-event counters during the runs (Falco's drop metrics, Tetragon's
   event metrics), reported next to KB's new `[KB] ingest:` counters.
7. **Thread coverage**: E14 (`scripts/bench/e14_threaded.py`) with each tool: does it see worker-thread activity?
8. **JIT false positives**: the benign JIT scenario (T-74) and real JIT servers (E15) against each tool's
   executable-memory rule.

## Procedure

1. **Offline (done):** drafts, ground truth, scoring kit, tests, predictions.
2. **Clone and install (needs approval):** clone the VM, install one tool at a time, record versions.
3. **Validate the drafts on the tool**: `falco -V falco_kblab_rules.yaml`; `falco -L` and the field list for every
   VERIFY line; `tetra tracingpolicy add` for each policy. Fix names and fields, keep a diff of what changed, re-run
   `compare.py validate`.
4. **Smoke test** each primitive with a one-line trigger (read `/etc/shadow`, one ptrace, one connect to 4444, one RW to
   R-X flip) before the corpus run; a rule that cannot fire on its own primitive is a draft defect.
5. **Capture:** run the lab runner (`runner.py`, observe-only for KB) for the configuration, writing the tool's JSON
   output to a file beside the corpus (`falco -o json_output=true`; `tetra getevents`).
6. **Score:** `compare.py score --executions <exported run> --falco f.jsonl --tetragon t.jsonl`, using
   `executions_from_run` for the pid and window map. Compare against `predict`: every surprise is a finding.
7. **Overhead and thread runs** as above, then report.

## Decision rules (what each outcome means for KB)

| If the measurement shows | Then |
| --- | --- |
| F1 alerts on the hard negatives as predicted and identity-scoped exceptions remove them without losing the attacks | implement provenance and identity exceptions (T-66) as the first borrowed feature |
| a tool separates a matched pair using context KB does not record (parent, unit, container, user) | record that context as a feature; contract change, decision D5 |
| neither tool detects the beacons and neither can express them | the beacon pair is an inherent limit of behaviour-only detection; keep T-68 (timing path) as KB's own work |
| a tool's in-kernel filtering gives clearly lower overhead on the C3 harness | prioritise the in-kernel syscall set (H5) |
| a tool exports drop metrics KB lacks | extend KB's counters to an export over the Unix socket |
| a tool sees worker threads at acceptable cost | adopt its thread aggregation for the syscall dimension (decision D4) |
| JIT workloads trigger its executable-memory rule too | an identity-scoped exemption is needed in every tool, not a KB defect |

## Licensing and clean-room rule

KB is GPL-3.0. Reimplement **ideas and documented behaviour** only. Do not copy rule text, policy files, BPF code or
userspace code from any of these projects into this repository without checking its license first (from memory, and to
be verified before any reuse: Apache-2.0 code can be incorporated into GPL-3.0 with attribution; GPL-2.0-only code
cannot; Tetragon's BPF programs are GPL-2.0 while its userspace is Apache-2.0). The drafts in this directory are written
from the tools' public documentation for our own scenarios; if the stock rulesets are used in F0 they are run, not
copied. Kernel modules (LKRG) and log-analysis stacks (Wazuh) are out of scope for this comparison.

## Limits (to state in any report)

One VM, one kernel, loopback traffic, scripted scenarios, 5 repeats per scenario, drafts written by KB's authors (a
tool's own experts would write better rules), tools run in a non-container, non-Kubernetes setting they were not tuned
for. A result describes this lab workload only.
