# Design: process-context gate for automatic containment on a beacon alert

Status: **implemented (control plane only), default off, not yet measured.** No wire change, no sensor (`kb-core`) change.
Evaluation must follow [`detection-evaluation-protocol.md`](detection-evaluation-protocol.md): develop on the tuning set,
score the held-out set once. Related: [`exfil-chain-detection-design.md`](exfil-chain-detection-design.md).

## 1. Problem

The beaconing detector (`internal/detection/exfil.go`) combines connection-timing entropy with a CUSUM test on connection
counts. On the attack laboratory's matched pair (a scripted C2 beacon and a benign heartbeat built to match it in interval,
size and ports; 20 executions each) timing entropy and bytes sent do not separate the classes (AUC 0.56 and 0.45), and the
detector alerted on neither. So when it does fire on a real host, the evidence is timing regularity plus a volume shift, and
regular, shifting traffic is also produced by telemetry agents and pollers. A comm that opts into automatic NAMESPACE
containment (`auto_namespace_on_exfil_beacon`) therefore accepts that a legitimate poller can be contained on timing alone.

## 2. Change

A new setting, `exfil_chain.beacon_needs_context` (default `false`). When it is `true` and a beacon alert fires:

1. The alert is raised exactly as before, with three extra evidence lines: `tree_file_evidence=<bool>`,
   `tree_file_dim=<score>`, `dest_unvouched=<bool>`.
2. Automatic NAMESPACE containment (only for a comm that already opted in with `auto_namespace_on_exfil_beacon`) is applied
   **only if both** hold: the beacon's process tree shows secret-file evidence at or above `exfil_chain.file_min`, and the
   beacon's destination is unvouched (not in `known_destinations`; loopback counts only with `include_loopback`).
3. Otherwise the containment is withheld, logged, and audited as `EXFIL_BEACON_CONTAIN_WITHHELD` with the same context.

The gate only **narrows** an existing opt-in. It never adds a containment, never changes a zone, and never suppresses the
alert. With the setting off, behaviour and alert contents are unchanged. It works without `exfil_chain.enabled` (it does not
need the chain alert); it reuses `file_min` and `include_loopback`.

Implementation: `treeCache.FileEvidence` (read-only subtree query, same depth and visit limits and exited-child TTL as
`CheckChain`; it does not consume the once-per-incident state), `ControlPlane.OnNetFlow`, `policy.ExfilChainConfig`.

## 3. What it does not do (stated so it is not mistaken for a fix)

- It does **not** make timing or volume separate a beacon from a heartbeat. That is a measured negative result, and this
  gate does not change it. It adds a second, independent condition for the enforcement step only.
- A beacon whose process tree never read a secret (a pure C2 channel, or one that receives commands later) is **not**
  contained under the gate. This trades recall for fewer false containments and is the reason the gate is opt-in. The alert
  still fires.
- Secret-file evidence is the existing file dimension (any access scoring at or above `file_min`), so legitimate work that reads
  `/etc` or `~/.ssh` and polls an unvouched host still passes. `known_destinations` is the only per-host control.
- The destination is the last connect seen for the flow that tripped the detector, not a reputation or prevalence signal.
- Evidence timestamps are kbd arrival times, as in the chain alert; the gate uses presence, not order.
- No claim about production rates. Not measured on the attack lab or LID-DS yet.

## 4. Expected behaviour (to be measured, not assumed)

| Case | Beacon alert | Containment (opted-in comm, gate on) |
| --- | --- | --- |
| tree read secrets, destination unvouched | yes | yes |
| tree read secrets, destination vouched | yes | withheld |
| no secret evidence, destination unvouched | yes | withheld |
| loopback destination, `include_loopback: false` | yes | withheld |
| no per-comm opt-in | yes | none, with or without the gate |

## 5. Acceptance, set before any measurement

1. Default configuration behaviour is unchanged: shipped config pins `beacon_needs_context: false`; shipped tests green.
2. Unit tests cover the table in section 4 and a read-only check of `FileEvidence` (done: `beacon_context_test.go`).
3. Before any detection claim: replay the lab corpora's trees (the `replay_test.go` pattern) on the tuning set only, report
   `k of n` with Wilson intervals with and without the benign hosts vouched, then run the held-out set once.
