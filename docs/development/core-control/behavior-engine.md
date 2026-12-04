# Behavior Engine Architecture & Implementation Report

**Status:** Completed — implemented in `kb-core/userspace/behavior/` (`kb_behavior.c`, `kb_rules.c`) and `kb-core/include/kb_behavior.h`.

The scoring engine in Kernel Borderlands has been updated from a simple arithmetic weighted-average risk score to a robust, sequence-aware **Behavior Engine**. This ensures that the detection mechanism is harder to evade, explains its reasoning clearly, matches sequential attack chains, and maintains backward compatibility with the existing Go control plane.

## 1. Core Architecture

The new pipeline processes raw telemetry events as follows:

```mermaid
graph TD
    RawEvent[eBPF Telemetry Events] --> EvAccumulator[Evidence Accumulator]
    EvAccumulator --> PatternMatcher[Attack Chain Rule Engine]
    PatternMatcher --> StateMachine[Behavioral State Machine]
    StateMachine --> ZoneMapper[Zone Mapper]
    ZoneMapper --> IPCBridge[IPC Bridge Dispatch]
```

### Components Built & Integrated
- **Evidence Accumulator** ([kb_evidence.c](file:///home/emergence/Desktop/kernel-borderlands/kb-core/userspace/behavior/kb_evidence.c)): Tracks process behavioral indicators using a 64-bit bitmask and records sequential history in a chronological bounded ring buffer.
- **Rule Engine / Pattern Matcher** ([kb_rules.c](file:///home/emergence/Desktop/kernel-borderlands/kb-core/userspace/behavior/kb_rules.c)): Evaluates rules against process evidence, checking required/optional flags, temporal sequences, and time window constraints.
- **State Machine** ([kb_behavior.c](file:///home/emergence/Desktop/kernel-borderlands/kb-core/userspace/behavior/kb_behavior.c)): Maintains process state across seven ordered states: `SAFE`, `OBSERVED`, `SUSPICIOUS`, `BORDERLANDS`, `COMPROMISED`, `CONTAINED`, and `RECOVERING`.
- **Telemetry Sensor Integration** ([kbd_sensor.c](file:///home/emergence/Desktop/kernel-borderlands/kb-core/userspace/sensor/kbd_sensor.c)): Intercepts eBPF events and syscall entropy metrics, feeds the Behavior Engine, maps states to legacy zones, and transmits transitions over the Unix socket bridge.

---

## 2. Behavioral States & Rules Mapping

Process states are strictly ordered to prevent detection evasion, except for **direct promotions**: a rule that declares a source state two or more levels below its target (`min_source_state + 1 < target_state`) is exempt from the one-level-at-a-time safety clamp in `kb_behavior_evaluate()`. The shipped direct promotions are `known_ioc_sequence` (SAFE → COMPROMISED) and `proc_mem_write_borderlands` (SAFE → BORDERLANDS; the specification's `OBSERVED --> BORDERLANDS : Memory Injection (process_vm_writev)` edge and its `shellcode_injection` sample rule). State transitions are driven by specific rules:

| Source State | Target State | Rule Name | Matching Criteria | Reason |
| :--- | :--- | :--- | :--- | :--- |
| **SAFE** | **OBSERVED** | `unexpected_outbound_connection` | Outbound TCP/UDP connection | `KB_REASON_OUTBOUND_CONNECT` |
| **SAFE** | **OBSERVED** | `privilege_change_observed` | Drop in UID/EUID or cap expansion | `KB_REASON_PRIVILEGE_CHANGE` |
| **SAFE** | **OBSERVED** | `high_syscall_entropy_observed` | Syscall profile KL-divergent deviation | `KB_REASON_HIGH_SYSCALL_ENTROPY` |
| **SAFE** | **OBSERVED** | `first_anomaly_observed` | Any anomaly flag set (catch-all first step; OBSERVED maps to the SAFE zone, so it is not visible to the control plane) | `KB_REASON_FIRST_ANOMALY` |
| **OBSERVED** | **SUSPICIOUS** | `multi_anomaly_suspicious` | 3+ distinct anomalous indicators set | `KB_REASON_MULTI_ANOMALY` |
| **OBSERVED** | **SUSPICIOUS** | `privilege_plus_network_suspicious` | Privilege change + outbound connect | `KB_REASON_PRIVILEGE_PLUS_NETWORK` |
| **OBSERVED** | **SUSPICIOUS** | `cred_file_access_suspicious` | Touch shadow, passwd, sudoers, or SSH key | `KB_REASON_CRED_FILE_ACCESS` |
| **OBSERVED** | **SUSPICIOUS** | `anon_exec_mapping_suspicious` | Anonymous executable memory mapping (`KB_EV_ANON_EXEC`), by itself | `KB_REASON_ANON_EXEC_MAPPING` |
| **OBSERVED** | **SUSPICIOUS** | `shell_spawn_suspicious` | Shell spawn (`KB_EV_SPAWNED_SHELL`; not set when the exec has a controlling tty, i.e. an operator shell) | `KB_REASON_SHELL_SPAWN` |
| **SUSPICIOUS** | **BORDERLANDS** | `rwx_memory_abuse` | RWX mapping by an already-suspicious process. The rule's source state keeps a lone RWX mapping from a *clean* process from escalating, but `anon_exec_mapping_suspicious` (above) makes a process SUSPICIOUS on a plain anonymous-exec mapping, so a JIT runtime (which does both) reaches BORDERLANDS without any other evidence; see the note below | `KB_REASON_RWX_MEMORY` |
| **any** (Direct) | **BORDERLANDS** | `proc_mem_write_borderlands` | Cross-process memory write (`process_vm_writev` / proc mem), from any state | `KB_REASON_PROC_MEM_WRITE` |
| **SUSPICIOUS** | **BORDERLANDS** | `ptrace_injection_borderlands` | Ptrace call from suspicious process | `KB_REASON_PTRACE_INJECTION` |
| **SUSPICIOUS** | **BORDERLANDS** | `c2_port_connection` | Connection to common C2 port (e.g. 4444) | `KB_REASON_C2_PORT_CONNECT` |
| **SUSPICIOUS** | **BORDERLANDS** | `rapid_connect_burst_borderlands` | Rapid connections to multiple distinct destination IPs (`KB_EV_RAPID_CONNECT_BURST`) | `KB_REASON_RAPID_CONNECT_BURST` |
| **BORDERLANDS** | **COMPROMISED** | `reverse_shell_compromised` | Sequence: Outbound Connect $\rightarrow$ Spawn Shell | `KB_REASON_REVERSE_SHELL_CHAIN` |
| **BORDERLANDS** | **COMPROMISED** | `injection_ptrace_compromised` | Sequence: RWX Mapping $\rightarrow$ Ptrace Injection | `KB_REASON_INJECTION_CHAIN` |
| **BORDERLANDS** | **COMPROMISED** | `injection_proc_mem_compromised` | Sequence: RWX Mapping $\rightarrow$ cross-process memory write (in <30s) | `KB_REASON_INJECTION_CHAIN` |
| **BORDERLANDS** | **COMPROMISED** | `escalation_exfil_compromised` | Privilege gained + outbound connect + credential-file access (shadow, passwd or SSH key) within 120 s | `KB_REASON_ESCALATION_EXFIL_CHAIN` |
| **SAFE** (Direct) | **COMPROMISED** | `known_ioc_sequence` | Sequence: Exec $\rightarrow$ Outbound $\rightarrow$ RWX (in <30s) | `KB_REASON_KNOWN_IOC_SEQUENCE` |

**Reconciled 2026-12-04 (code is authoritative here).** This table previously omitted six shipped rules (`first_anomaly_observed`,
`anon_exec_mapping_suspicious`, `shell_spawn_suspicious`, `rapid_connect_burst_borderlands`, `injection_proc_mem_compromised`,
`escalation_exfil_compromised`), all present since the first behaviour-engine commit, and implied that a lone memory mapping from
a clean process cannot reach BORDERLANDS. It can: owners decided the shipped rules stand and the documentation follows them.
**Known limitation, measured:** on JIT-heavy workloads (Rails, Ruby, Tomcat/JVM, ZipSlip) a *normal* run and an exploit run
trip the identical chain (`first_anomaly_observed`, `anon_exec_mapping_suspicious`, `rwx_memory_abuse`) and both end in
BORDERLANDS, so the zone does not separate attack from normal there, and any later attack signal is hidden behind a zone that is
already saturated (`docs/development/detection-evaluation-protocol.md` section 10). The planned mitigation is identity-scoped,
operator-declared handling of known JIT runtimes, not a change to these rules.

### JIT scoping (opt-in, default off)

An operator can declare JIT runtimes in `jitpolicy.yaml` (`docs/development/jit-scoping-design.md`). The sensor marks a
process at exec when its executable path equals a declared path (`jit_scoped` in the evidence record, re-evaluated on every
exec, not inherited by children). For a marked process, a rule is evaluated on `flags & ~(ANON_EXEC | RWX_MAPPING | WX_TRANSITION)`
when it has **no sequence constraint and its required flags lie entirely within that mask** (this includes "none"). In the
shipped table that is `first_anomaly_observed`, `multi_anomaly_suspicious` (its count), `anon_exec_mapping_suspicious` and
`rwx_memory_abuse`; the test is by rule shape, not name, so rules loaded from `rules.yaml` are treated the same way. Every
other rule, notably `known_ioc_sequence`, the ptrace and `/proc` injection chains, `proc_mem_write_borderlands`,
`c2_port_connection`, `reverse_shell_compromised` and `shell_spawn_suspicious`, sees all flags. The raw flags stay recorded
and exported. A process that is not declared behaves exactly as above.

---

## 3. Backward Compatibility & IPC Bridge Integration

To avoid breaking the Go control plane (which relies on `KBZone` (Safe, Suspicious, Borderlands)), we map behavioral states to legacy zones before dispatching over the Unix socket:

* **SAFE** & **OBSERVED** $\rightarrow$ `KB_ZONE_SAFE`
* **SUSPICIOUS** & **RECOVERING** $\rightarrow$ `KB_ZONE_SUSPICIOUS`
* **BORDERLANDS**, **COMPROMISED** & **CONTAINED** $\rightarrow$ `KB_ZONE_BORDERLANDS`

This mapping is applied transparently inside `kbd_sensor.c`:
1. The scoring engine continues to run in the background as an **advisory tool** (providing risk score trends for visualization).
2. The Behavior Engine evaluates the process state, and the resulting state is mapped to `kb_zone_t`.
3. If the mapped zone changes, a zone transition message is sent to the Go Control Plane.
4. The control plane continues to trigger automated enforcement (e.g. throttling/cgroups) when a process enters `KB_ZONE_BORDERLANDS`.

---

## 4. Verification & Testing

A standalone unit test suite ([test_behavior.c](file:///home/emergence/Desktop/kernel-borderlands/kb-core/tests/test_behavior.c)) was built to validate the behavior engine logic:
* Checks sequential transitions (`SAFE` $\rightarrow$ `OBSERVED` $\rightarrow$ `SUSPICIOUS` $\rightarrow$ `BORDERLANDS` $\rightarrow$ `COMPROMISED`).
* Checks direct IOC compromise triggers (`SAFE` $\rightarrow$ `COMPROMISED`).
* Validates time window constraints (ensuring temporal sequences expire when they span beyond the defined window).

The unit test run completed successfully:
```bash
$ ./tests/test_behavior
Running test_initialization... PASS
Running test_sequential_transitions... PASS
Running test_direct_ioc_compromised... PASS
Running test_time_window_validation... PASS

All unit tests passed successfully!
```

Additionally, all Go Control Plane tests pass successfully, confirming that the bridge integration remains fully backward-compatible.
