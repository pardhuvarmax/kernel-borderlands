# Identity-scoped handling of JIT runtimes in the behaviour engine: design proposal

**Status:** IMPLEMENTED, NOT YET EVALUATED (section 10). Written 2026-12-04; **D1 and D2 decided 2026-12-04 (section 8)**. Section 4 step 1
is amended by D2: the list lives in its own file `jitpolicy.yaml`, not in `policy.yaml`.
**Author:** Pardhu (with Claude). **Consulted:** `docs/development/core-control/behavior-engine.md` (updated today to match the
shipped rules), `docs/development/core-control/wire-protocol.md`, `docs/features/CWP.md` (section 5 identity, section 11
evasion), `docs/architecture/kbd-contracts.md`, `docs/development/detection-evaluation-protocol.md` (sections 8 to 10).

## 1. Problem, with the measurement

On JIT-heavy workloads a **normal run and an exploit run take the same rule chain and both end in BORDERLANDS**
(external LID-DS run, protocol section 10): `first_anomaly_observed`, then `anon_exec_mapping_suspicious` (OBSERVED to
SUSPICIOUS on a lone anonymous-exec mapping), then `rwx_memory_abuse` (SUSPICIOUS to BORDERLANDS on any RWX mapping).

| Scenario | Exploit reaches BORDERLANDS | Normal reaches BORDERLANDS |
| --- | --- | --- |
| CVE-2018-3760 (Rails/Ruby), CVE-2019-5418 (Rails/Ruby), CVE-2020-9484 (Tomcat/JVM), ZipSlip (runtime to be confirmed from the corpus) | 5/5 each | 5/5 each |

Two consequences. (a) **False containment:** every normal run of these workloads is would-contain (`CGROUP_THROTTLE`
under enforcement). (b) **Hidden signal:** once a process is already in BORDERLANDS from ordinary JIT behaviour, a real
attack signal (shell spawn, outbound connect, C2 port) cannot change its zone, so the zone carries no information. The
CouchDB scenario shows the contrast: its normal run stays at SUSPICIOUS and its exploit reaches BORDERLANDS 5/5 (shell spawn
to SUSPICIOUS first, then `rwx_memory_abuse` or `c2_port_connection`), i.e. the zone separates when ordinary behaviour does not
already trip the memory rules.

**Important honesty about "detection" here:** the current 5/5 on these exploits is not detection; it is the workload's own
behaviour, identical to normal. Any fix that removes the false containment will also remove that 5/5 unless some other rule
fires for the exploit. The gain is a zone that means something, not a higher attack rate on these scenarios.

## 2. Doc versus code (resolved)

The behaviour-engine doc said a lone RWX mapping from a clean process is not enough (JITs map RWX), but six shipped rules,
including `anon_exec_mapping_suspicious`, were missing from its table and make exactly that escalation possible. Owner
decision 2026-12-04: **the shipped rules stand; the doc follows the code** (done: `behavior-engine.md` now lists all rules and
the limitation). This design therefore does **not** change those rules for ordinary processes.

## 3. Goals and non-goals

Goals: stop declared JIT runtimes from saturating at BORDERLANDS on memory evidence alone; keep every other signal live for
them; change nothing for any process that is not declared; default off.
Non-goals: no change to the state machine's rules or thresholds for undeclared processes; no learned/automatic JIT
detection; no change to the composite score (advisory); no containment-policy change (that is CWP's job).

## 4. Proposal

1. **Operator declares runtimes** in `config/policy.yaml`, next to `exfil_chain` (default: empty list, feature inert):
   ```yaml
   jit_runtimes:                 # executables whose anonymous-exec / RWX mappings are routine
     - path: /usr/local/openjdk-8/bin/java
       sha256: <optional, recommended>   # CWP section 5 layered identity: path first, hash when given
   ```
2. **Delivery:** `kbd` pushes the list to the sensor at connect time in the same frame shape as msg_types 6 and 7 (header,
   `uint32 count`, 64-byte zero-padded path keys), as one **new additive `msg_type`** (see decision D1). **Q2, answered from
   `kbd_sensor.c`:** it is *not* simply ignorable. The sensor reads its connect-time frames with sequential readers, frame order
   on the wire is not guaranteed, and a blind length-prefixed reader that receives a frame of another type drains and discards
   it (the sensitive-paths reader carries a stash precisely because of this). A new type must use the peek-and-leave pattern of
   the CPM and CWP readers (`MSG_PEEK | MSG_DONTWAIT`, consume only a recognised type) and be tested with both arrival orders,
   or the registry can be silently lost, which would leave scoping silently off. An older sensor build that never reads the new
   type leaves the frame unread in the socket; whether that blocks later frames must be tested, not assumed.
3. **Marking:** at exec the sensor resolves the canonical exe path (post-symlink, as CWP section 5.2) and, if it matches,
   sets a per-process `jit_scoped` bit in the evidence record. Children do not inherit it (a JVM that execs a shell: the
   shell is undeclared, so `shell_spawn_suspicious` still applies to it and to the parent's tree evidence).
4. **Effect, and only this:** for a `jit_scoped` process the *generic escalators* evaluate on
   `flags & ~JIT_MASK`, with `JIT_MASK = ANON_EXEC | RWX_MAPPING | WX_TRANSITION`. Affected rules:
   `first_anomaly_observed`, `multi_anomaly_suspicious` (the count), `anon_exec_mapping_suspicious`, `rwx_memory_abuse`.
   **Not affected:** every chain or corroborated rule (`known_ioc_sequence`, `injection_ptrace_compromised`,
   `injection_proc_mem_compromised`, `proc_mem_write_borderlands`, `ptrace_injection_borderlands`, `c2_port_connection`,
   `reverse_shell_compromised`, ...) still sees the raw flags. Raw flags stay recorded and visible in telemetry.
5. **Observability:** a one-line sensor log and an audit entry when a process is scoped, so scoping is never silent; the
   journal transition lines already carry the rule name, so the effect is checkable with `rule_trace.py`.

## 5. Alternatives considered

| Option | Why not (or not first) |
| --- | --- |
| Require corroboration for the two generic rules, for everyone | Loses the lone-RWX detection everywhere, which the owners decided to keep; the lab's `memory_exploit` (a pure RWX loop in a `python` process) would go undetected |
| Match by `comm` | Spoofable (an attacker renames a binary `java`); CWP section 11.2 rejects name-only matching |
| Structural JIT heuristics (code-cache size, timing) | No reliable discriminator between a JIT and shellcode staging at this layer; would be a tuning exercise on a few scenarios |
| Report-only (let BORDERLANDS stand, stop containing it, e.g. CWP) | Leaves the zone saturated, so attack signals stay hidden; does not address (b) |

## 6. Security analysis

- **Attacker inside a declared JVM (the intended case):** its memory flags no longer move the zone, but shell spawn, outbound
  connect, credential reads and C2 ports all still do, and now from a process that is not already at BORDERLANDS.
  The residual risk is an attack whose only observable is anonymous-exec memory, inside a declared runtime: it is invisible to
  the zone by design, exactly as it already is to the 5/5 saturation.
- **Binary replacement:** path-only identity is replaceable; the optional `sha256` closes it (CWP section 11.1).
- **Over-broad list:** declaring `python` would blind the lab's `memory_exploit`; the doc and the example must say "only
  runtimes that genuinely JIT". The audit entry in step 5 makes an over-broad list reviewable.
- **Container root and symlinks:** LID-DS runs the JVM inside a container, where the exe path is the container's view.
  Whether the sensor sees the same canonical path the operator would list (CWP section 11.3) is **open question Q1**, to be
  answered on a real container run before any claim.

## 7. Evaluation plan (draft pre-registration; frozen when the implementation commit is made, before any data)

Follows the protocol: no tuning on held-out data, run once, intervals, honest caveats.

- **Tuning data (already seen, usable):** `batch4` and `batch9-external` plus `rule_trace.py` output. Used only to find which
  executables the JIT processes are (comm and exe histograms) and to write the `jit_runtimes` list. The list is frozen from
  these before the new run.
- **Held-out data (new executions, new seeds, new run):** the JIT scenarios on a fresh lab clone, **two arms**: (A) LID-DS as
  shipped (`tty=True`), and (B) no-tty (`KB_LIDDS_NO_TTY=1`) so `shell_spawn_suspicious` can contribute; **B is the primary
  arm**, because under A the shell-spawn rule is silent for the whole dataset and would hide the benefit. Scenarios: the four
  JIT ones above plus CouchDB, MySQL, nginx (CVE-2017-7529) and EPS as non-JIT controls; 10 repeats of normal and exploit,
  seed range 41xx; plus the synthetic lab set for regression.
- **Measured:** per scenario and mode, `k of n` with Wilson intervals for BORDERLANDS, >= SUSPICIOUS and would-contain; for
  exploit runs, which rule produced the highest transition (`rule_trace.py`); for normal runs, BORDERLANDS per run.
- **Pre-registered expectations:** (1) JIT-scenario normal runs reach BORDERLANDS in at most 1 of 10 (from 5/5). (2) JIT
  exploit runs that reached BORDERLANDS only through the memory chain now do not; the headline "attack zone rate" on those
  scenarios **falls** from 5/5 toward 0, and I expect exactly that on Tomcat and Ruby unless a non-memory rule fires; any run
  where one does is reported by rule. (3) Non-JIT controls and the synthetic lab set (including `memory_exploit`, since
  `python` is not declared) are unchanged within sampling noise. (4) A scoped-process count of zero on any JIT scenario means
  question Q1 answered "no" and the run is not scored for the claim.
- **Not claimed:** a detection-rate improvement on JIT scenarios. The claim is only that the zone stops being saturated and
  that undeclared processes are unchanged. If (2) shows the exploits simply disappear from the zone with no other rule
  firing, that is reported as a real loss of (illusory) signal, and the design is judged on whether operators prefer a quiet
  zone with missed memory-only attacks to a saturated one.

## 8. Decisions (owner, 2026-12-04)

**Decided:** D1 = yes, one additive `msg_type` with the peek-and-leave reader. D2 = a **separate file `jitpolicy.yaml`** (neither
`policy.yaml` nor CWP's signed `workloads.yaml`); kbd takes it through its own flag, a missing file means feature inert. The
original options and reasoning follow.

- **D1 (wire contract):** adding one new `msg_type` (kbd to sensor registry frame) is an additive wire change.
  `docs/architecture/kbd-contracts.md` and `wire-protocol.md` treat the contract as locked, so this needs the owner's explicit
  approval. If declined, the only wire-free route is kbd-side filtering of BORDERLANDS entries by exe identity, which does
  not unsaturate the sensor-side state machine and so does not fix (b).
- **D2 (where the list lives):** `policy.yaml` (proposed, next to `exfil_chain`) or `workloads.yaml` (CWP's file, signed).
  Mixing it into CWP's signed file couples two different meanings (protect from containment versus scope detection).

## 9. Implementation order (not started)

1. Decide D1 and D2. 2. Answer Q1 on a container run (read-only: log the canonical exe path the sensor sees); test Q2's both-arrival-orders case first.
3. Sensor: `jit_scoped` bit, registry receiver, masked evaluation in `kb_behavior_evaluate`; unit tests in
   `kb-core/tests/test_behavior.c` (undeclared unchanged; declared ignores the mask; chains unaffected).
4. kbd: policy parse, sender, shipped-config pin (empty list), tests. 5. Docs: `wire-protocol.md`, `behavior-engine.md`,
   `kbd-contracts.md`, `config/policy.yaml`. 6. Freeze, then run section 7 once.

## 10. As implemented (2026-12-04), and where it differs from the proposal

Commits: sensor core `6400f08`, registry and reader `42c3572`, kbd `35e20ad`. Unit tests: `kb-core/tests/test_behavior.c`
(5 new), `kb-core/tests/test_jit_registry.c` (6, run under ASan and UBSan), `kb-control-plane` policy, ipc and controlplane
tests (frame bytes, send order, nothing sent when unconfigured, empty frame, bounds, shipped-config pin). No end-to-end run on
a lab clone has been done yet; section 7 is still to be frozen and run.

Differences, each deliberate:
- **Identity is path only.** The optional `sha256` of section 4 is **not implemented**. `jitpolicy.yaml` refuses a `sha256`
  field instead of ignoring it, so nobody believes they have hash-verified identity. Binary replacement therefore remains
  possible for a declared path (section 6), and the sensor matches the exec event's path as given, without canonicalising it.
- **Separate file `jitpolicy.yaml`** (decision D2), read by `kbd --jitpolicy` (default `config/jitpolicy.yaml`, which is not
  shipped; `config/jitpolicy.example.yaml` is). A test fails if a live `config/jitpolicy.yaml` is added.
- **No audit entry.** Section 4 step 5 proposed one; the sensor cannot write kbd's audit log and the contract was kept
  additive (no new sensor-to-kbd message), so scoping is visible only in the sensor journal: `[JIT] PID=.. scoped: exe=..`,
  `[JIT] near miss: ..`, and the registry load line. `rule_trace.py` shows the effect.
- **Compatibility rules (found from the code, now in `wire-protocol.md`):** kbd sends the frame last and only when the file
  exists; the sensor reader runs before the containment handler. The root cause, the handler's fixed 256-byte drain of any
  unrecognised frame (it left a tail of longer frames and swallowed the frame behind shorter ones), was then **fixed in the
  sensor** (`kb_frame_discard_head`, 5 socketpair tests including a real command behind an unknown frame), so future additive
  messages are safe on new sensors. Old sensors keep the old drain, which is why the send-only-when-configured rule stays.
  An empty list pushes an empty frame (switches scoping off in a running sensor); deleting the file sends nothing.
- **Limits:** only processes exec'd after the registry is loaded are marked (a JVM already running when the sensor starts is
  not); not inherited by children; at most 64 paths of at most 63 bytes. Q1 (does the sensor see the container-view path the
  operator would list) is still open and is the first thing the lab run must answer, using the `[JIT] near miss` line.

## 11. Evaluation result (2026-12-04)

Pre-registered in `detection-evaluation-protocol.md` section 11 and run once; full result and caveats there. In short, on the primary no-tty arm:
false BORDERLANDS on normal runs fell from 20/40 to 0/40 (JIT workloads 20/20 to 0/20); the Tomcat exploit reached BORDERLANDS 5/5 through
`c2_port_connection` after a shell spawn while its normal run did not (0/5), which is the separation the design predicted; exploits that previously reached
BORDERLANDS only through the workload's own JIT behaviour (Rails x2, ZipSlip, 15 of 25) no longer do, and both Rails exploits became invisible to the zone, the
stated cost. Controls were unchanged. One pre-registered expectation was **not met** (the lab `process_injection` ON/OFF would-contain counts differed because kbd's
audit lost entries in 7 ON runs; the sensor behaved identically and a diagnostic did not reproduce it; cause unknown, open). Scoped coverage is 126 of 163 JIT
processes confirmed, 37 unverifiable because journald suppressed lines. A pre-existing finding this exposed: `shell_spawn_suspicious` makes every no-tty scenario's
normal run reach SUSPICIOUS, so the shipped tty dataset hides a SUSPICIOUS-level false-positive source as well as the benefit.

Added 2026-12-05 from a peer session's live observation (not measured by me): the sensor's exec hook does not exist until it logs
"All 6 hooks attached", which comes after the TLS uprobe scan and took several seconds on a lab clone. An exec in that window is never
seen, so a process started then has no exec path and cannot be scoped (it appears as `[JIT] candidate: ... <unknown: no exec event seen>`),
and a fixed sleep after a sensor start can race the window. This is one more case of the limit already listed in section 10 (only processes
exec'd after the sensor is attached are marked). The evaluation driver waited 12 s after each sensor restart before starting runs; whether
that always exceeded the attach window was not measured, so it is an uncontrolled factor in the scoped-coverage figure (126 of 163 confirmed).
