# Detection Evaluation Protocol (tuning vs held-out, rates with confidence intervals)

Status: **proposed 2026-11-23**, not yet run. Nothing here is a result. It fixes the rules *before* any tuning so that
a later "detection rate" cannot be the product of tuning against the data it is reported on.

Scope: the deterministic zone detector in `kbd` (SAFE/OBSERVED/SUSPICIOUS/BORDERLANDS, enforcement levels) **and** the
learned policy. The learned policy keeps its own gates in
[`control-aads/learned-policy-retraining.md`](control-aads/learned-policy-retraining.md) section 5; this document
supplies the data split, metrics and rules those gates are evaluated with. Scenario definitions:
`scripts/attack-lab/README.md`, `runner.py --list`. Real-exploit data: [`attack-lab-lidds-setup.md`](attack-lab-lidds-setup.md).

## 0. Resolved question: what drives zones (the specification is right)

An earlier draft of this document claimed the code contradicted the specification (section C: the composite score is
advisory only; zone transitions come only from sequence checks and rule matches). **That claim was wrong and is
withdrawn.** The audit reason `behavioral_threshold` is a hard-coded label for every zone transition
(`internal/audit/audit.go`, `LogZoneTransition`), not evidence of a score threshold. Zones are decided in the sensor
(`kb-core/userspace/sensor/kbd_sensor.c`: `next_zone = map_state_to_zone(record->state)`) from the behaviour state
machine, which is rule and chain based; the score is copied into the message as advisory data.

What actually fired in the LID-DS pilot (sensor journal on the clone, `[BEHAVIOR ENGINE]` lines, aggregated; host-wide,
so it includes the lab's own `python3`/`sudo` activity): `RWX_MEMORY` (chain `rwx_memory_abuse`) takes `java` and the
`gjs`/`gnome-shell` desktop processes SUSPICIOUS to BORDERLANDS; `ANON_EXEC_MAPPING` takes `java` and `chromium` to
SUSPICIOUS; `CRED_FILE_ACCESS`, `MULTI_ANOMALY` and `SHELL_SPAWN` also appear. So the benign-runtime false alarms are
**rule matches on executable-memory behaviour that JIT runtimes do legitimately**, which is tunable by rule, not a
score threshold. Two gaps follow, both proposals and not yet changes: (1) the audit log and the event metadata do not
record the reason or chain, which is why this needed the journal; recording them would make per-rule evaluation
possible; (2) **Why shells spawned by a compromised web server did not reach SUSPICIOUS in the LID-DS runs: traced, and it is a
test artifact.** The rule chain works (shell exec sets `SPAWNED_SHELL`; `first_anomaly_observed` takes SAFE to OBSERVED;
`shell_spawn_suspicious` takes OBSERVED to SUSPICIOUS; the sensor journal shows it firing for host shells, 3 times in one
EPS run window). But `kbd_sensor.c` clears `SPAWNED_SHELL` when the exec has a controlling tty ("a shell on a controlling
tty is an operator"), and LID-DS starts every container with `tty=True` (`lid_ds/sim/dockerize.py`). So in LID-DS every
in-container shell looks like an operator shell and the shell-spawn rule is off for the whole dataset. In the EPS run
examined, the victim container's 97 processes produced 2 sensor transitions (a `wget` to OBSERVED on outbound connect,
a `python3` to OBSERVED), and its 32 shells produced none. **Consequence: the LID-DS "attack children stayed SAFE" view
understates what KB does for a non-tty service container; it must not be read as a miss of the shell-spawn rule.**
**A/B run 2026-11-23 (clone `kbvm-pilot`, observe-only, `tty=False` via an env-gated clone-only patch of `dockerize.py`,
EPS_CWE-434 and ZipSlip, 5 repeats each, seed 21, same victim images):** victim shells (`sh`/`bash`/`dash`) that reached
SUSPICIOUS or higher: **tty 0 of 515 (normal) and 0 of 260 (exploit); no-tty 346 of 347 (normal) and 90 of 91
(exploit)**. The cause is confirmed. It does **not** make the rule discriminating for EPS: its *normal* workload spawns
shells too (the converter runs `sh -c`), so normal runs flag about 69 shells per run against about 18 per exploit run (the
exploit windows are about half as long). ZipSlip has no shells (Java), so it is unchanged. Audit entries per scenario are
comparable between the two settings (ZipSlip 1119 vs 1357 normal, 993 vs 1087 exploit), i.e. no new effect there. Corpus:
`~/kb-lidds-pilot-20261119/clone-corpora/batch5-notty/` (checksums alongside). Descriptive; 5 repeats per cell.
The `shell_spawn` rule is therefore a real signal for non-tty service containers but, by itself, it flags a service whose
normal job is spawning shells as strongly as it flags its compromise; a context condition (parent, arguments, what the
shell then does) is the lever, to be developed on the tuning set under section 4. Side note: the audit log recorded 0 entries for that EPS run, so the audit view shows only
transitions that the sensor reported for attributed pids.

**Per-rule view without a wire change (decided 2026-11-23).** Recording the reason in the audit log would need a new wire
field (the 40-byte `ZoneTransition` frame is full), so the product is unchanged and `scripts/attack-lab/rule_trace.py`
joins the sensor journal's `[BEHAVIOR ENGINE]` lines to a corpus by pid and time. On the LID-DS `default6` corpus (5
repeats, tty containers; per-run averages) the Node, Ruby, Java and Tomcat BORDERLANDS entries are the same chain in
normal and exploit runs: `first_anomaly_observed` -> `anon_exec_mapping_suspicious` (`ANON_EXEC_MAPPING`) ->
`rwx_memory_abuse` (`RWX_MEMORY`). Examples: CVE-2018-3760 1.8 vs 1.6 chains per normal vs exploit run; ZipSlip 11.4 vs
9.0; CVE-2019-5418 1.0 vs 0.8; CVE-2020-9484 `RWX_MEMORY` 0.6 vs 0.8. The only exploit-side chains that normal runs lack
there are `OUTBOUND_CONNECT` (CVE-2020-9484 1.0 and EPS 1.0 per exploit run, 0 in normal), which is the outbound
connection of the exploit's payload fetch. Descriptive; 5 repeats; the journal can under-count if it was rate-limited,
which the tool reports.

## 1. Ground truth

- Every execution has a label from outside the detector (the scenario kind and the logged action timeline;
  `first_malicious_ns` is the exact first malicious action). Labels are never detector inputs.
- Attack-matched benign scenarios exist for the main techniques (`README.md` "Matched pairs"). Each reported rate names
  its technique and its matched benign scenario.
- **Detection** of an attack run = the attack's process tree reaches at least the stated level (SUSPICIOUS, or
  BORDERLANDS, reported separately) after `first_malicious_ns`. **Time to detect** = that event minus
  `first_malicious_ns`. A level reached before the first malicious action counts against the false-positive side, not
  as a detection.
- **False positive** = a benign execution whose process tree reaches the level, and (in observe-only) every
  `OBSERVE_ONLY_WOULD_*` audit entry on a benign process, counted per benign hour.

## 2. Pre-registered split (fixed now; do not edit after tuning starts)

Split by scenario *family*, not by run, so no near-copy of a held-out run is ever tuned on.

| Set | Attack scenarios | Benign scenarios |
| --- | --- | --- |
| **Tuning** | `credential_access`, `exfil_staging`, `exfil_small_real`, `exfil_bulk_real`, `c2_beacon_real`, `network_c2`, `memory_exploit`, `privilege_escalation`, `evasion_slow` | `benign_admin`, `benign_admin_privileged`, `benign_backup_bulk`, `benign_backup_etc`, `benign_backup_remote`, `benign_compile`, `benign_credential_audit`, `benign_database`, `benign_heartbeat_real`, `benign_idle`, `benign_telemetry_small`, `benign_web` |
| **Held-out** (never inspected, never tuned on) | `credential_dump`, `exfil_slow_real`, `exfil_via_known_host_real`, `c2_beacon_via_known_host_real`, `process_injection` | `benign_credential_report`, `benign_backup_new_host`, `benign_heartbeat_new_host`, `benign_telemetry_new_host` |
| **External** (never tuned on) | LID-DS real exploits (all scenarios already captured, plus their normal runs) | same |

Notes: `process_injection` is the only injection scenario, so it is held out entirely (no tuning example of that
technique; this tests generalisation honestly, and a low result is a finding, not a defect of the split).
`memory_exploit`, `privilege_escalation` and `evasion_slow` are single-instance techniques kept in tuning; their
held-out check is a **fresh-seed** re-run (below). Held-out runs use seeds 9001 and above; tuning uses seeds below 9000.

## 3. Run counts and intervals

- Tuning scenarios: at least 10 runs each. Held-out scenarios: at least 20 runs each, collected **once**, after the
  tuning is frozen. Benign: enough runs for at least 10 benign hours across the benign set.
- Every rate is reported as `k of n` with a 95 % **Wilson** interval (5 of 5 is roughly 57 % to 100 %, so "100 %" from 5
  runs is not reported). Ratios across scenarios are never averaged into a single "accuracy" figure.
- Per-technique rates, time-to-detect (median and p95), and false positives **per benign hour** are the headline
  numbers. Plain accuracy is not reported (benign activity vastly outnumbers attacks in service).
- Threshold-bearing detectors also get a sweep (true-positive rate against benign-hours false positives across the
  threshold range) on the tuning set; the operating point is chosen there, and only that one point is scored on
  held-out.

## 4. Tuning rules

1. Any change to a threshold, weight, rule or allowlist is made using **tuning-set data only** and recorded in a table
   (knob, old, new, reason, tuning-set effect) in the results document.
2. The held-out set is run **once per frozen configuration**. If the result is disappointing and the configuration is
   changed, the held-out set is spent for that configuration family: the new result is reported as "second look" with
   both numbers, or a fresh held-out set is defined and registered first.
3. No change may remove a documented detection (CPM/CWP protections, PID-1 rules, credential-path rules) to lower
   false positives. Exemptions (for example JIT runtimes) must be narrow, named and measured for the detections they
   cost.
4. Configurations stay observe-only for measurement. Enforcement runs are a separate, later study (time to *applied*
   enforcement, disruption of legitimate processes).

## 5. What is reported, and what is not claimed

Reported: per technique and per tuning/held-out/external set, `k of n` with intervals, time to detect, false positives
per benign hour, the knob table, the configuration hash and corpus ids. Always stated: observe-only, sample sizes,
the split, and that the tuning numbers are not results.

Not claimed: any overall detection rate; any rate on techniques not in the corpus; resistance to an adaptive attacker
(a purple-team or evasion study is a separate item, not part of this protocol); production false-positive rates (the
benign hours are lab workloads, not weeks of real traffic).

## 6. Baselines for context

Falco (stock rules) and Tetragon on the same scenarios and the same split, run by the comparison kit
(`scripts/attack-lab/comparison/`). Their rates are computed with the identical definitions above. The comparison is
descriptive: different tools have different units of alert.

## 7. Order of work

1. (Done: section 0.) Decide whether to record rule reason and chain in the audit log and event metadata, so every rate can be broken down per rule.
2. Freeze the baseline configuration; collect the tuning set (10 runs per scenario) and the benign hours.
3. Diagnose misses and false alarms on the tuning set only (for example why a web server spawning a shell is not
   raised, why JIT runtimes cross the score threshold on their own) and make changes under section 4.
4. Freeze; collect the held-out set once; score; report with intervals.
5. Run the external LID-DS set once on the final configuration; report separately.

## 8. Baseline on the tuning set (collected 2026-11-23/24; frozen configuration; nothing tuned yet)

Corpus: `~/kb-lidds-pilot-20261119/clone-corpora/batch6-tuning/corpus/20261123T232459/` (checksums in
`../tuning.sha256`): clone `kbvm-pilot`, kbd observe-only, schema 7, `KB_SENSOR_EXIT_STATE=all`, `KB_BYTES_SENT=1`, the 21
tuning scenarios of section 2 at 10 runs each (210 executions, seed 1), 409,840 events, 0 stream gaps, audit export
ok. Produced by `analyze.py` and `rule_trace.py`. These are **tuning-set numbers; they are not results**, and the
held-out set has not been run.

Reached SUSPICIOUS or higher (alert level) / reached BORDERLANDS (the level at which enforcement acts), `k of 10`:

| Attack | SUSPICIOUS+ | BORDERLANDS | Rule that did it |
| --- | --- | --- | --- |
| `credential_access`, `exfil_small_real`, `exfil_bulk_real`, `privilege_escalation`, `evasion_slow` | 10/10 each | 0/10 each | `CRED_FILE_ACCESS` |
| `exfil_staging` | 10/10 | 0/10 | `SHELL_SPAWN` (and credential access) |
| `memory_exploit` | 10/10 | **10/10** | `ANON_EXEC_MAPPING` then `RWX_MEMORY` |
| `c2_beacon_real`, `network_c2` | **0/10** | 0/10 | stops at OBSERVED (`OUTBOUND_CONNECT`/first anomaly) |

Attacks overall: SUSPICIOUS+ 70/90 (78 %, Wilson 95 % [0.68, 0.85]); BORDERLANDS (would contain) 10/90 (all
`memory_exploit`). Time from the first malicious action to the first zone audit entry: median 25 ms, max 8.0 s (n = 63
flagged attacks that produced an audit entry).

Benign: SUSPICIOUS+ 50/120 (42 %, [0.33, 0.51]); BORDERLANDS 0/120. The five flagged families are the designed hard
negatives that touch credential files (`benign_admin_privileged`, `benign_backup_bulk`, `benign_backup_etc`,
`benign_backup_remote`, `benign_credential_audit`), each 10/10, all through the **same** `CRED_FILE_ACCESS` rule that
catches the attacks; the other seven benign families are 0/10.

Reading, per the protocol's definitions: at alert level the detector separates credential-touching attacks from
non-credential benign work, but **not** from credential-touching benign work (same rule, same outcome, by design of
the matched pairs). At the level enforcement acts on, there are **0 false containments in 120 benign runs but only 1 of 9
attack techniques is contained**, and both C2 beacon scenarios are not even alerted. The levers this points to, to be
developed on the tuning set only (section 4): escalation of credential access followed by an outbound connection or
bytes sent to BORDERLANDS (the exfiltration chain) without escalating `benign_backup_remote`; and a path for periodic
beaconing to reach SUSPICIOUS. Not claimed: any rate beyond these tuning scenarios, or anything about enforcement.

### 8.1 Why both C2 beacon scenarios are missed, and why that is not a quick fix (2026-11-24)

Characterisation test `kb-control-plane/internal/detection/lab_patterns_test.go` feeds the beacon detector (`exfil.go`) the
timing patterns the lab produces. Results (entropy threshold 1.2, 60 s CUSUM buckets): the lab's `c2_beacon_real`
pattern (20 check-ins at 1 s) has entropy 0.00 but no CUSUM crossing, so no `Beacon` verdict; **a perfectly steady beacon
is never flagged at any length** (600 check-ins at 1 s, 120 at 10 s: entropy 0.00, CUSUM false); a low-and-slow pattern
whose rate then steps up (10 s x 40 then 2 s x 200) is flagged; bursty traffic (entropy 1.34) is not. The detector
therefore targets the design doc's low-and-slow-with-drift regime, and its two-signal rule exists on purpose ("a single
quiet cron job has low entropy but no volume shift"). The lab's matched benign `benign_heartbeat_real` has the **same
timing** as the attack beacon (same interval, size and ports; only process and file-access context differ), so an
entropy-only alert would raise the heartbeat as often as the beacon: it would trade 10 benign alerts (tuning set) for 10
attack alerts, with no separation. Consequence: the beacon misses are a documented blind spot for steady beacons, not a
tuning defect; the separating information for this pair is context (process, file access, destination), which is a
policy-layer design and not an entropy threshold. No product change was made.

## 9. Held-out run for the exfil-chain alert: pre-registered 2026-11-26 (before any held-out data was collected)

Implementation frozen at commit `9d0a1d9` (`kbd` built from that source, static, clone-only drop-in), tuning results in
`exfil-chain-detection-design.md` section 9. No change to code, policy defaults or thresholds between that measurement
and this run. Held-out scenarios exactly as in section 2: attacks `credential_dump`, `exfil_slow_real`,
`exfil_via_known_host_real`, `c2_beacon_via_known_host_real`, `process_injection`; benign `benign_credential_report`,
`benign_backup_new_host`, `benign_heartbeat_new_host`, `benign_telemetry_new_host`. 20 runs each (180 executions per
configuration), seeds 9001 (config A) and 9002 (config B), on clone `kbvm-pilot`, observe-only, `include_loopback: true`,
`file_min` 60. **Config A** vouches `127.0.0.3` and `127.0.0.5` (the lab's `KNOWN_HOSTS`, the configuration the
destination-mix scenarios are designed for); **config B** vouches nothing. Both are run, once each, and both are reported;
neither is chosen after seeing results. Measure: executions with at least one `EXFIL_CHAIN_SUSPECTED` audit entry, `k of 20`
with 95 % Wilson intervals, per scenario and per pair.

Expected before running (so a surprise is visible): under A, `exfil_via_known_host_real` and
`c2_beacon_via_known_host_real` go to a vouched host and are **missed** (0 alerts; the design's stated limit); the
`*_new_host` benign scenarios use unvouched hosts and are **falsely alerted** if they read secret files (the credential
evidence condition decides: `benign_backup_new_host` should alert, `benign_telemetry_new_host` and
`benign_heartbeat_new_host` should not, they read no secrets); `credential_dump` and `process_injection` make no
unvouched connection and should not alert. `exfil_slow_real` (secrets, slow upload to an unvouched host) should alert.
Under B every one of these destinations is unvouched. Not claimed whatever the outcome: a production false-alert rate, or
generalisation beyond these scenario families. After this run the held-out set is spent for this implementation; any
later change is evaluated on a newly registered set.

**Result (scored 2026-11-30):** see `exfil-chain-detection-design.md` section 10. Summary: 8 of the 9 predictions above held;
`credential_dump` alerted 20/20 although predicted not to (it connects to an unvouched host, so the alert is correct). Config A:
attacks 40/100, benign 20/80; config B: attacks 60/100, benign 40/80. The held-out set is spent for this implementation.

## 10. External run (LID-DS real exploits): pre-registered 2026-12-01 (before any external data was collected)

Protocol section 7 step 5: the LID-DS set, run once on the final configuration, reported separately from the lab's
tuning and held-out sets. **Status of "external":** nothing in `kbd`, the policy defaults or the sensor was tuned on
LID-DS data. LID-DS was, however, looked at: batch 4 (`default6`, `mysql`) was analysed and explained the shell-spawn
finding (`tty=True`). That run is kept as the **reference** below, and this run uses new executions (seed 31, batch 4 used
seed 11), so these numbers are a fresh measurement but not blind to the dataset's existence. Say so wherever they are cited.

**Configuration (frozen):** `kbd` built static from commit `4330cb9` (code identical to `9d0a1d9` apart from gofmt),
`KB_OBSERVE_ONLY=1`; policy = the kbvm policy that batch 4 ran under, plus `exfil_chain: {enabled: true}` (`file_min` 60,
`include_loopback` false, `known_destinations` empty, no `auto_namespace_on_exfil_chain`); sensor binary unchanged
(`1f3654f38ec1519e`) with `KB_SENSOR_EXIT_STATE=all` and `KB_BYTES_SENT=1`. New linked clone `kbvm-ext` of snapshot
`pre-lidds-pilot`, host-only, no default route. LID-DS is run **as shipped** (containers with `tty=True`), so the sensor's
shell-spawn rule is silent for the whole dataset (`attack-lab-lidds-setup.md`); this is the honest as-shipped condition and
it is carried as a caveat on every number. No no-tty variant is part of this registration.

**Runs:** the same eleven scenarios and groups as batch 4 (`default6`, `mysql` with `n 0`, `couchdb` with `1`, `dvwa`
normal and exploit-120 s, `juice` with `SQLInjectionCred`); 5 repeats of normal and exploit each, seed 31, `--gap 15`,
timeout 420 s. `CVE-2020-13942` and `CVE-2020-23839` stay out (their exploit does not complete yet). Only executions
with `attack_ok` true count as exploit runs; failed exploits are listed, not scored.

**Measured, per scenario and mode:** `k of n` with 95 % Wilson intervals for (a) at least one `EXFIL_CHAIN_SUSPECTED`
audit entry, (b) at least one alert of any type, (c) maximum zone reached, (d) containment applied (observe-only: would-have),
and for normal runs the alerts per run-hour. Per-rule transitions come from `rule_trace.py` on the sensor journal.
Comparison to batch 4 is descriptive: the new alert changes no zone, so (c) and (d) should match batch 4 within sampling
noise, which is also a regression check on the feature.

**Expected before running (so a surprise is visible):**
1. Normal runs: no `EXFIL_CHAIN_SUSPECTED` in any scenario (0 of 5 each): ordinary LID-DS web traffic does not read
   secret files at tree score 60 or more.
2. Exploit runs: at most 2 of 5 per scenario raise `EXFIL_CHAIN_SUSPECTED`; most scenarios 0 of 5. LID-DS payloads are
   mostly remote code execution or file disclosure, not read-secret-then-connect-out chains.
3. Zone and containment outcomes per scenario match batch 4 (same sensor, same rules); the RWX/anon-exec JIT false
   containment seen on JVM, Apache, Node and Ruby workloads reappears in the normal runs.
4. Not claimed whatever the outcome: a detection rate for real-world attacks, or any statement about scenarios outside
   these eleven. A zero on the new alert is the expected, not a failure.

The run is done once on this configuration. An infrastructure failure (VM hang, out of disk) is re-run unchanged and logged;
nothing is retuned after seeing results.

**Result (collected 2026-12-01/02, scored once):** corpus `batch9-external` (110 executions: 40 valid exploit runs, 55 normal runs,
15 exploit runs not scored; seed 31, one pass, 6 groups, no out-of-memory kills, no stream gaps in the smoke run), kept off-repo
with sha256 files; scorer `scripts/attack-lab/lidds_score.py`, reference `batch4` scored the same way. Run at frozen hashes:
`kbd` `e959c42e2384adb3`, sensor `1f3654f38ec1519e`, policy `2a58cd9e0900a9ac`. All figures `k of n` with 95 % Wilson interval.
- **Prediction 1 held:** `EXFIL_CHAIN_SUSPECTED` on normal runs 0/55 [0-7 %].
- **Prediction 2 held:** `EXFIL_CHAIN_SUSPECTED` on valid exploit runs 0/40 [0-9 %]; no other alert type wrote an audit row either (0/95).
  The new alert contributes nothing on this dataset, as expected: its payloads are code execution and file disclosure, not
  read-secret-then-connect-out.
- **Prediction 3 held:** zones and would-contain per scenario match batch 4 exactly (same k of n in every shared scenario),
  so the feature changes no zone, and the JIT false containment reappears in normal runs (Rails, Ruby, Tomcat, ZipSlip: 5/5
  normal runs reach BORDERLANDS through `anon_exec_mapping_suspicious` then `rwx_memory_abuse`).
- **Zones do not separate attack from normal on this dataset:** BORDERLANDS on 25/40 exploit runs [47-76 %] and on 30/55 normal
  runs [42-67 %]. In `CVE-2018-3760`, `CVE-2019-5418`, `CVE-2020-9484` and `ZipSlip` the exploit and the normal run trip the
  identical rule chain (`rule_trace.py`), so the signal is the workload's JIT behaviour, not the attack. `CVE-2017-12635_6`
  (CouchDB) is the one scenario where they differ: the exploit reaches BORDERLANDS 5/5 (shell spawn, outbound connect, C2-port
  connect, RWX) and normal runs 0/5, with normal runs reaching SUSPICIOUS only. Not detected at all: `CVE-2012-2122` (MySQL
  auth bypass), `CVE-2017-7529` (nginx memory leak) and `EPS_CWE-434` (file upload), 0/5 each: the exploit makes no exec,
  memory or credential-file event the rules see. These are n = 5 per cell; read intervals, not point rates.
- **Not scored (listed, as registered):** `CWE-89-SQL-injection` x5 (the attacker script raised in every run), `PHP_CWE-434` x5
  and `Juice-Shop` x5 (exploit did not complete; Juice timed out with the attacker container already gone). They are scenario
  failures recorded by the runner's own `attack_ok` criteria, the same ones the pilot documented, not infrastructure faults, so
  no rerun. Their normal runs are scored.
- **Caveats carried:** LID-DS run as shipped (`tty=True`, so the shell-spawn rule is silent for operator-style shells);
  this is zone state of the sensor's rules, not the composite score; batch 4 was looked at before this run (section 10 preamble),
  so this is a fresh measurement but not blind to the dataset; no detection rate for real-world attacks is claimed. The
  "BORDERLANDS entries per normal hour" column varies about 2x between identical configurations (e.g. `CVE-2020-9484` 884 vs
  1884) because it counts thread-level entries over runs of about 7 minutes; do not quote it as a rate.
- **Consequence for the work plan:** the lever that matters on real workloads is not another exfiltration alert. It is making
  `anon_exec_mapping_suspicious` / `rwx_memory_abuse` workload-aware (JIT runtimes) so the signal that remains separates attack
  from normal. Any such change is evaluated on a newly registered set. The external set is spent for this configuration.

## 11. JIT scoping evaluation: pre-registered 2026-12-04 (before any held-out data was collected)

Evaluates `docs/development/jit-scoping-design.md` (implemented, sections 8 to 10 there). Everything below is frozen at the
commit that adds this section; the run uses new executions only.

**Frozen configuration.** Source commit `2d688a5`. `kbd` built from the unchanged Go sources (`kbd-jit`, sha256
`d605020dcbaea5cb`), sensor built on the clone from that tree (`kbd_sensor-jit`, `269fe29f21a0744205bc52cab441928edf07521ae2e8e812988f0395a3b4401a`),
baseline `policy.yaml` (`49627c266608ff1b`, no `exfil_chain`), `KB_OBSERVE_ONLY=1`, `KB_SENSOR_EXIT_STATE=all`, `KB_BYTES_SENT=1`,
isolated clone `kbvm-jit` (4 vCPU, kernel 6.8.0-147). The two configurations differ only in `jitpolicy.yaml`:
**ON** declares exactly `/usr/local/openjdk-8/bin/java`, `/usr/bin/java`, `/usr/local/bin/ruby`, `/usr/bin/nodejs`; **OFF** is
`runtimes: []` (scoping off). The list was frozen from tuning data (below) and is not edited after seeing held-out results.

**Tuning data (already seen; used only to write the list and these expectations).** `batch4`, `batch9-external`, and four small
exploratory runs on `kbvm-jit` (`q1-check`, `q2-ruby-notty`, `q3-discovery`, `q4-declared`, seeds 77 to 80, n = 1 per cell,
sensor `[JIT]` logs). They showed: the executables that map anonymous executable or RWX memory in these scenarios are the Tomcat
JVM (`/usr/local/openjdk-8/bin/java`), the ZipSlip JVMs (`/usr/bin/java`, the invoked path, not the JDK 11 symlink target), Ruby
(`/usr/local/bin/ruby`) and the V8 runtime the Rails asset pipeline uses (`/usr/bin/nodejs`); the LID-DS client containers
(`/usr/bin/python3`) and host harness Python also map such memory and are deliberately **not** declared. With the four declared
and no-tty containers, all four normal runs stayed below BORDERLANDS and the Tomcat exploit reached it through
`unexpected_outbound_connection`, `shell_spawn_suspicious` and `c2_port_connection`.

**Held-out data: new executions, same scenario families.** Honest limit stated up front: the scenarios are the ones the list and
design were derived from, so this tests the mechanism on fresh executions, not generalisation to unseen workloads.
- **Primary arm: no-tty** (`KB_LIDDS_NO_TTY=1`, `lidds-batches/dockerize-no-tty.patch`), because with as-shipped `tty=True` the shell-spawn
  rule is silent for the whole dataset and would hide the benefit. LID-DS scenarios: JIT group `CVE-2018-3760`, `CVE-2019-5418`,
  `CVE-2020-9484`, `ZipSlip`; control group (nothing declared applies) `CVE-2017-7529`, `EPS_CWE-434`, `CVE-2012-2122`,
  `CVE-2017-12635_6`. 5 repeats of normal and of exploit per scenario, seed 4101, in ON then OFF (same seed, same order).
  Only exploit runs with `attack_ok` true are scored; others are listed.
- **Lab regression set:** synthetic `memory_exploit` and `process_injection` (python, not declared), 10 runs each, seed 4101, ON and OFF.
- **Secondary arm: as shipped (tty), ON only,** the four JIT scenarios, 5 repeats, seed 4102, compared with `batch9-external` (OFF, seed 31).

**Measured.** Per scenario and mode, `k of n` with 95 % Wilson intervals for: reaches BORDERLANDS; reaches >= SUSPICIOUS;
would-contain; and for the highest transition the rule that caused it (`rule_trace.py`). Scoped coverage from the sensor journal: every
`java`, `ruby` and `nodejs` process of the JIT scenarios must have a `[JIT] ... scoped` line; a `[JIT] candidate: ... <unknown: no exec
event seen>` for one of them voids that cell's scoping claim and is reported.

**Pre-registered expectations (written before running; a miss is reported, not explained away).**
1. **False containment removed.** JIT-group normal runs reach BORDERLANDS in OFF about 5/5 each (as in `batch9`) and in ON in at most
   1 of 5 each; pooled over the four scenarios at most 4 of 20 (an upper bound I expect to beat by a wide margin).
2. **Separation on Tomcat.** `CVE-2020-9484` ON: exploit reaches BORDERLANDS in at least 4 of 5 through a non-memory rule
   (`shell_spawn_suspicious`, `c2_port_connection` or `unexpected_outbound_connection` chain), normal in at most 1 of 5.
3. **Loss on the others, reported as a loss.** Rails (`CVE-2018-3760`, `CVE-2019-5418`) and ZipSlip exploits ON reach BORDERLANDS in at
   most 1 of 5 each (the earlier 5/5 was the workload, not the attack); I expect most of them to show no transition at all. A
   quiet zone with missed memory-only attacks is the stated trade-off of this design, not a failure of the test.
4. **Controls unchanged.** For the four control scenarios, ON and OFF reach BORDERLANDS and >= SUSPICIOUS in the same number of runs
   within 1 of 5 per cell, and no `[JIT] scoped` line appears for them (their processes are not declared).
5. **Regression set unchanged.** `memory_exploit` and `process_injection` ON and OFF give the same would-contain count (the python
   test processes are not declared); any difference is a defect.
6. **Secondary arm:** with tty, ON normal runs of the JIT group reach BORDERLANDS in at most 1 of 5 each and ON exploits do not separate
   from normal (shell-spawn silent), so the as-shipped dataset cannot show a detection gain.

**Not claimed whatever the outcome:** a detection-rate improvement on JIT scenarios (the claim is a zone that carries information and
no false containment), anything about runtimes or workloads outside these scenarios, hash-verified identity (path-only here), or
that exploit-side losses are acceptable in production (that is the operator's call). The set is spent for this configuration after
one run; infrastructure failures (hang, full disk) are rerun unchanged and logged, never retuned.

**Result (run 2026-12-04, scored once; corpus `batch10-jit`, 240 executions, sha256-verified, off-repo; scorers `lidds_score.py` and
`jit_eval_report.py`).** Frozen hashes as registered, no aborts, skips or out-of-memory kills, the registry checked at every ON/OFF
switch. Primary arm (no-tty, seed 4101), `k of n` [95 % Wilson]:
- **BORDERLANDS on normal runs: ON 0/40 [0-9 %], OFF 20/40 [35-65 %].** JIT group alone ON 0/20, OFF 20/20 (Rails x2, Tomcat, ZipSlip 5/5 each).
- **BORDERLANDS on valid exploit runs: ON 10/39 [15-41 %], OFF 25/40 [47-76 %].** ON: Tomcat 5/5 and CouchDB 5/5, nothing else. The 15 that
  OFF had and ON lost are Rails (`CVE-2018-3760`, `CVE-2019-5418`) and ZipSlip, 5/5 each in OFF where their normal runs were 5/5 too:
  that signal was the workload, not the attack. ON, both Rails exploits show no transition at all (0 at >= SUSPICIOUS), `CVE-2019-5418`
  has n = 4 (one exploit run not valid), and the ZipSlip exploit sits at SUSPICIOUS exactly like its normal run.
- **Expectations:** (1) met (JIT normal 0/20 against the bound of 4/20); (2) met (Tomcat exploit ON 5/5, 4 of them attributed to
  `c2_port_connection` after `shell_spawn_suspicious`, the fifth unattributed because the journal under-counts; normal 0/5; in OFF the exploit
  also reached BORDERLANDS but so did normal, 5/5, so nothing separated); (3) met, as a loss; (4) met (controls identical k of n in ON and OFF,
  no control process scoped); (6) met (as-shipped tty arm: ON normal 0/20 and ON exploits 0/20 at BORDERLANDS, Tomcat exploit and normal both 5/5 at
  SUSPICIOUS, so the shipped dataset cannot show a gain, as predicted).
- **Expectation 5 NOT MET.** `memory_exploit`: would-contain 10/10 in ON and OFF. `process_injection`: ON 0/10 would-contain and 3/10 BORDERLANDS in
  the kbd audit, OFF 10/10 and 10/10. What was established: the sensor emitted identical transitions in both (all 20 runs `proc_mem_write_borderlands`
  to BORDERLANDS, from the sensor journal), so the loss is in kbd's audit records (7 of the 10 ON runs have no audit entries at all, the other 3 only a
  first-sight deferral); python is not declared, so scoping does not apply to it. An unregistered diagnostic (alternating ON, OFF, ON, OFF with fresh
  seeds 4201 to 4204, 10 runs each) gave 10/10 would-contain every time, so it did not reproduce and is not configuration-dependent. A run-by-run
  cross-check of sensor journal against kbd audit over all 199 primary and regression runs found disagreements only in these 7 ON runs plus
  journald-suppression under-counts of the journal; no LID-DS run lost audit entries, so the LID-DS figures above stand. The cause of the intermittent
  kbd audit loss is **unknown** and is an open follow-up (it concerns short-lived processes after a long run), not attributed to scoping and not explained away.
- **Scoped coverage:** 126 of 163 JIT-runtime processes (java, ruby, nodejs in the JIT scenarios, ON) have an explicit `[JIT] scoped` line. The other 37 cannot
  be verified: journald suppressed sensor log lines (239 suppression notices in that window). None of the 37 made any state transition, so there is no
  evidence of a scoping gap, but full coverage is not proven.
- **Side effect of the no-tty arm, not pre-registered:** with no-tty containers every scenario's normal run reaches SUSPICIOUS (ON 30/40, OFF 40/40) because
  `shell_spawn_suspicious` now fires on ordinary shells, so SUSPICIOUS carries no information there and BORDERLANDS is the level that separates. The as-shipped tty
  dataset was hiding this as well as the benefit.
- **Not claimed:** a detection-rate gain (exploit BORDERLANDS fell from 25/40 to 10/39, by removing the 15 that were workload artefacts); behaviour on workloads
  outside these scenarios (this tested fresh executions of the scenarios the list was derived from); hash-verified identity (path only). The set is spent for this
  configuration.
