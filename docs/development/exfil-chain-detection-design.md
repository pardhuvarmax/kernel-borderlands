# Design: tree-level exfiltration-chain alert, gated by destination novelty

Status: **implemented 2026-11-24 (control plane only), default disabled; not yet measured.** No wire change, no sensor
(`kb-core`) change. Differences from the proposal below are listed in section 8.
Evaluation follows [`detection-evaluation-protocol.md`](detection-evaluation-protocol.md); this is developed on its
**tuning** set only and scored once on the held-out set.

## 1. Problem, with the numbers behind it

On the tuning set (protocol section 8), the credential-theft and exfiltration attacks (`exfil_small_real`,
`exfil_bulk_real`, `exfil_staging`) reach SUSPICIOUS through `CRED_FILE_ACCESS` or `SHELL_SPAWN` but never BORDERLANDS, so
they are alerted at best and never contained (0 of 90 attack executions contained except `memory_exploit`). Escalating
"secret read + network" is not safe by itself: the matched benign work shows the **same** tree evidence
(`tree_file_net` = 15 for the exfiltration attacks and for `benign_backup_remote`; `benign_backup_bulk` in some runs).
The sensor also cannot link the pieces: in `exfil_small_real` the secrets are read by `sudo tar` and the upload is sent
by the payload's own process, so a per-process rule never sees both. What separates the designed pairs is the
**destination** (and volume), which the sensor does not see but the control plane already derives
(`dest_class`, `dest_known` against `policy.yaml` `known_destinations`, `BytesSentKiB`).

## 2. Proposal

A new control-plane detection, in `kbd` (Go), evaluated on each `process_state` for a process tree:

> **EXFIL_CHAIN_SUSPECTED** when, within one process tree (a root and its descendants, including children that exited in
> the last 120 s, exactly the existing `tree.go` aggregate), **all** hold:
> 1. secret-file evidence: the tree's file dimension is at or above the credential-access level (`tree_dim_file` >= the
>    level `CRED_FILE_ACCESS` produces; 70 in the lab corpora);
> 2. network evidence: a connection by some process in the tree to a destination that is **not** in `known_destinations`
>    (`dest_known` = 0) and not loopback-excluded by policy (see 5);
> 3. volume: `BytesSentKiB` summed over the tree is at least a configurable floor (default off = not required), only
>    when the sensor ran with `KB_BYTES_SENT=1`; with no data the condition is "unknown" and does not by itself
>    suppress or trigger;
> 4. ordering: the secret read precedes the connection (the sensor already orders events per process; across the tree,
>    use first-seen timestamps of the two kinds of evidence).

**Output: an alert, not a zone change.** It raises `pb.Alert{AlertType: "EXFIL_CHAIN_SUSPECTED", Severity: "HIGH"}` through
the existing `fanOutAlert`, writes an audit row (`EXFIL_CHAIN_SUSPECTED`, with the tree root, the evidence values and
the destination), and is rate-limited per tree like `exfilAlertMinInterval`. It does **not** set BORDERLANDS and does not
change the sensor's zone for any process.

**Enforcement: opt-in per comm, default off**, the same posture as `auto_terminate` and
`auto_namespace_on_exfil_beacon` (`policy.yaml`): a new `auto_namespace_on_exfil_chain` per-comm flag (default false)
applies NAMESPACE containment to the tree root, with `OBSERVE_ONLY_WOULD_*` honoured, through the existing enforcement
path (`enforcement/`, which keeps CPM/CWP protections, PID 1, kernel threads and the confidence gate). Nothing is
contained automatically by default.

## 3. Why this shape (and what it deliberately does not do)

- **No sensor or wire change.** The 40-byte `ZoneTransition` frame and the 128-byte `ProcessState` are untouched; every
  input already exists in `kbd` (`treeCache`, `netFlowCache`, `IsKnownDestination`, counters).
- **`known_destinations` stays an input feature that never suppresses containment** (its documented contract in
  `policy.yaml`). Here it only *withholds a new alert* for a vouched destination; it does not turn off any existing
  zone, alert or containment.
- **Alert-first** because the benign twin is indistinguishable on file+network evidence. With `known_destinations` empty
  (the default), every destination is "unknown", so a remote backup raises the alert too. That is acceptable as an alert
  and would not be as an automatic action, hence opt-in enforcement.

## 4. Expected behaviour on the lab's pairs (to be measured, not assumed)

| Scenario | Set | Expected alert | Why |
| --- | --- | --- | --- |
| `exfil_small_real`, `exfil_bulk_real`, `exfil_staging` (sends nothing: expected **no** alert on condition 2/3) | tuning | yes, yes, no | secrets + unknown destination (+ volume) |
| `benign_backup_remote`, `benign_backup_bulk` | tuning | no **only if** their hosts are in `known_destinations`; otherwise yes | same evidence as the attacks |
| `exfil_via_known_host_real` | held-out | **no** (missed by construction) | destination is vouched; the documented limit of destination gating |
| `benign_backup_new_host`, `benign_telemetry_new_host` | held-out | yes (a false alert) | unknown destination, benign |
| `credential_access`, `privilege_escalation`, `evasion_slow`, `memory_exploit` | tuning | no (condition 2 absent) | no outbound connection to an unknown host |
| every other benign family | tuning | no | no secret evidence |

The held-out pairs are the honest test: one is missed and one is falsely alerted **by design**, and the report states
both. A reader should not be able to mistake "tuned to the lab's destination plan" for general detection.

## 5. Risks and open questions (decide before implementation)

1. **Lab labels leak through the destination plan.** Setting `known_destinations` to the benign hosts (127.0.0.3/.5)
   tells the detector which side is benign. The attack-lab README already calls this out for `known_destinations`. The
   evaluation must report results **with and without** the benign hosts listed, and the held-out `*_new_host` /
   `*_known_host` scenarios exist to expose it. Open: do we list them for the tuning measurement at all?
2. **Loopback and private destinations.** Every lab destination is loopback, which a real deployment would not alert on.
   Open: exclude loopback (as `dest_class` allows) in production policy, and have the lab override it with an explicit
   setting so the measurement stays possible, without that override ever shipping in the default.
3. **Tree attribution of long-lived shells and containers.** An interactive shell tree that reads `/etc/shadow` and
   later connects out would alert. That is intended, but the alert text must name the evidence so an operator can
   judge it, and the per-tree rate limit must hold.
4. **Order condition across processes** uses first-seen times, which can be wrong under heavy event drops
   (`telemetry_gap`). When a gap is flagged, the alert should say so and not claim ordering.
5. **PID reuse:** tree keys must use the existing start-time guard (`VerifyStartTime`), as the zone path does.
6. **Safety review:** the enforcement part reuses the existing path and gates; the review needed is for the new policy
   key, its default (false), and the audit/alert contract, not for a new kill path.

## 6. Implementation outline (after approval)

- `internal/controlplane/tree.go`: an accessor for the subtree's first-seen secret-evidence time, connection
  destination(s) and summed `BytesSentKiB` (new fields on `treeNode`, set in `Update`).
- `internal/controlplane/controlplane.go`: evaluate on `OnProcessState` after `treeCache.Update`; alert, audit, rate-limit;
  optional per-comm action through the existing enforcement call used by `EXFIL_BEACON_SUSPECTED`.
- `internal/policy/policy.go`: `AutoNamespaceOnExfilChain` per-comm flag (default false), `config/policy.yaml` comment,
  `policy_test.go`/`shipped_test.go` (shipped config must keep it false).
- Tests: table-driven replay of the lab corpora's process trees (the existing `replay_test.go` pattern), plus unit tests
  for each condition and for the default-off behaviour.
- Docs: `docs/architecture/kbd-contracts.md` (new alert type), this document, the protocol doc's results, `CHANGELOG.md`.

## 7. Acceptance (set now, before any measurement)

1. Default configuration behaviour is unchanged: no new automatic action, no new zone change, shipped tests green.
2. On the tuning set: the alert fires for `exfil_small_real` and `exfil_bulk_real` in at least 9 of 10 runs each with the
   benign hosts listed, and does not fire for the other tuning families; the numbers are also reported without the
   benign hosts listed.
3. Held-out run **once** on the frozen implementation; reported per pair with `k of n` and Wilson intervals, including
   the expected miss (`exfil_via_known_host_real`) and the expected false alert (`benign_backup_new_host`).
4. No claim about production false-alert rates; the benign hours are lab workloads.

## 8. As implemented (2026-11-24) and where it differs from the proposal

Files: `kb-control-plane/internal/controlplane/tree.go` (`SetFileMin`, `NoteUnvouchedDest`, `CheckChain`),
`controlplane.go` (`maybeExfilChain`, hooks in `OnProcessState` and `OnNetFlow`), `internal/policy/policy.go`
(`exfil_chain` block, per-comm `auto_namespace_on_exfil_chain`), `config/policy.yaml`, tests in
`controlplane/exfil_chain_test.go` and `policy/*_test.go`. Alert type `EXFIL_CHAIN_SUSPECTED`, audit action of the same
name. The full module test suite passes.

Differences, each deliberate:
1. **Disabled by default** (`exfil_chain.enabled: false`), not alert-on-by-default. Real hosts produce file-plus-network
   evidence constantly (ssh and git read `~/.ssh` and connect out), so an on-by-default alert would be noise. The
   shipped config is pinned disabled by `shipped_test.go`.
2. **Ordering is informational.** The tree records kbd *arrival* times, not sensor event times, so "file evidence before
   the connect" is reported in the alert (`yes` / `no` / `unknown`) but does not decide the verdict (a read reported
   after the connect would otherwise be wrongly rejected).
3. **Volume (condition 3) is not implemented yet.** `BytesSentKiB` arrives in a separate counters message; the alert
   fires on file evidence plus an unvouched connection only. Volume gating is a later, measured addition.
4. **Loopback is excluded by default** and included with `include_loopback: true` (the lab sets it; it never ships on).
5. **One alert per incident:** a node that alerted suppresses alerts for its ancestors and for any node whose subtree
   contains it; the same pid does not re-alert.
6. Evidence thresholds use the sensor's file dimension (`file_min`, default 60; the lab's credential reads score 70),
   not a per-file-type distinction, so any file access scoring at or above `file_min` counts.

Measured on the tuning set: not yet (section 7 acceptance criteria still to be run).

## 9. Tuning-set measurement (2026-11-24; clone `kbvm-pilot`; tuning data, not results)

Setup: locally built `kbd` (static, clone-only systemd drop-in; the packaged binary untouched), kbd observe-only,
`exfil_chain.enabled: true`, `include_loopback: true`, `file_min` 60, the same 21 tuning scenarios x10 and seed 1 as the
frozen baseline (protocol section 8), schema 7, `KB_SENSOR_EXIT_STATE=all`, `KB_BYTES_SENT=1`. **Config B**: no
`known_destinations`. **Config A**: `127.0.0.3` and `127.0.0.5` (the benign lab hosts) vouched for. Corpora with checksums:
`~/kb-lidds-pilot-20261119/clone-corpora/batch7-exfilchain/corpus-{B,A}` (455,144 and 493,153 events, 0 stream gaps,
audit export ok, 0 out-of-memory kills). Counted: executions with at least one `EXFIL_CHAIN_SUSPECTED` audit entry, `k of 10`,
95 % Wilson interval.

| Scenario | B: none vouched | A: benign hosts vouched |
| --- | --- | --- |
| `exfil_small_real`, `exfil_bulk_real` | 10/10 each [0.72, 1.00] | 10/10 each |
| `exfil_staging` | 10/10 | 10/10 |
| `evasion_slow` | 5/10 [0.24, 0.76] | 5/10 |
| `credential_access`, `privilege_escalation`, `memory_exploit`, `c2_beacon_real`, `network_c2` | 0/10 each [0.00, 0.28] | 0/10 each |
| `benign_backup_remote`, `benign_backup_bulk` | **10/10 each** (false alerts) | 0/10 each |
| the other ten benign families | 0/10 each | 0/10 each |
| **Attacks / benign alerted** | 35/90 [0.29, 0.49] / **20/120 [0.11, 0.24]** | 35/90 / **0/120 [0.00, 0.03]** |

Against section 7: (1) default behaviour unchanged: shipped tests green and the feature is off in the shipped config
(the baseline run was not repeated with the feature off, because nothing in the default path changed); (2) `exfil_small_real`
and `exfil_bulk_real` alert in 10/10 in both configurations (criterion met). The "no alert on the other tuning families"
part is **not** met as written, and two predictions in section 4 were wrong: `exfil_staging` (10/10) and `evasion_slow`
(5/10) alert, because both make connection attempts (the lab's staging attempts a connect to a loopback host with no
listener, which is network evidence). They are attack scenarios, so these are plausibly true positives, but they were not
predicted and the criterion text stands unmet; (3) the held-out run has **not** been done.

**Reading, and the caveat that matters most.** The 20/120 to 0/120 change between B and A is produced by vouching for
exactly the hosts the benign scenarios use. It shows the gate works as designed, **not** that false alerts are low in
general: it is the label leak section 5.1 warned about. The honest false-alert number for an operator who has not listed
their backup host is configuration B (20/120). The held-out `benign_backup_new_host` / `benign_telemetry_new_host`
(unvouched benign destinations) and `exfil_via_known_host_real` (attack to a vouched host, missed by construction) are the
test of generalisation and are still to be run, once, on this frozen implementation. Not changed by the feature: zones,
containment, and the five attacks that make no unvouched connection (credential access, privilege escalation, memory
exploit, both C2 scenarios), which stay as in the baseline.

## 10. Held-out result (collected 2026-11-24 on the clock of clone `kbvm-pilot`, scored 2026-11-30; HELD-OUT SET NOW SPENT for this implementation)

Pre-registration: `detection-evaluation-protocol.md` section 9 (commit `11ad626`, before any held-out data existed). Implementation
`9d0a1d9`, `kbd` binary sha256 prefix `28183b0ad1dd7f70` (identical to the tuning run), observe-only, `include_loopback`,
`file_min` 60. 180 executions per configuration, 20 per scenario, seeds 9001 (config A: `127.0.0.3`/`.5` vouched, the lab's
`KNOWN_HOSTS`) and 9002 (config B: nothing vouched); 463,520 and 406,291 events, 0 stream gaps, audit export ok, 0 errors,
0 out-of-memory kills. Corpora and checksums: `~/kb-lidds-pilot-20261119/clone-corpora/batch8-heldout/`. Counted: executions
with at least one `EXFIL_CHAIN_SUSPECTED` audit entry, `k of 20`, 95 % Wilson interval (0/20 = [0.00, 0.16], 20/20 = [0.84, 1.00]).

| Scenario | Kind | A: lab hosts vouched | B: nothing vouched | Pre-registered expectation |
| --- | --- | --- | --- | --- |
| `exfil_slow_real` | attack | 20/20 | 20/20 | yes: **as expected** |
| `exfil_via_known_host_real` | attack | **0/20 (missed)** | 20/20 | A: miss by construction; B: yes: **as expected** |
| `c2_beacon_via_known_host_real` | attack | 0/20 | 0/20 | no: as expected |
| `process_injection` | attack | 0/20 | 0/20 | no: as expected |
| `credential_dump` | attack | 20/20 | 20/20 | no: **WRONG** (see below) |
| `benign_backup_new_host` | benign | **20/20 (false alert)** | 20/20 | yes (by design): as expected |
| `benign_credential_report` | benign | 0/20 | **20/20 (false alert)** | not predicted |
| `benign_heartbeat_new_host`, `benign_telemetry_new_host` | benign | 0/20 each | 0/20 each | no: as expected |

Totals: config A attacks 40/100 [0.31, 0.50], benign **20/80 [0.17, 0.35]**; config B attacks 60/100 [0.50, 0.69], benign
**40/80 [0.39, 0.61]**.

**One pre-registered prediction was wrong.** `credential_dump` (reads the credential store, writes it to a file, then
connects to port 4444) alerted 20/20 in both configurations; I predicted no alert because I assumed it made no unvouched
connection. It does connect, to a lab host that is not vouched, so the alert is a correct detection, not a false one. As in
the tuning set (staging, evasion), my reading of what each lab attack does on the network was incomplete.

**Reading.** (1) The destination gate behaves as designed on the pairs built to test it: an exfiltration to a vouched host
is missed, and a legitimate backup to a host the operator has not vouched for is alerted. (2) The false-alert side is
large: with the lab's own vouched hosts, 20/80 benign runs alert (every `benign_backup_new_host` run); with nothing vouched,
40/80 (a benign credential report and a backup to a new host). The alert is only as good as the operator's
`known_destinations`; it is a triage alert, not a verdict, and is correctly shipped disabled with enforcement opt-in.
(3) Attacks that make no unvouched connection (`process_injection`, beaconing to a vouched host) are untouched by this
feature, as expected. Not claimed: any production false-alert rate (lab workloads, a pilot sample), or that destination
gating helps against an attacker who uses a vouched host. No tuning was done after this run; the held-out set is spent, and any
change to the implementation needs a newly registered set.
