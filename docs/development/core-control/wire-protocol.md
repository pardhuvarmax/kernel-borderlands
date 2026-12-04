# KB Wire Protocol — kbd_sensor ↔ kbd daemon

**Rewritten in full** to match `kb-core/userspace/bridge/kb_bridge.h`/`.c` and
`kb-core/userspace/sensor/kbd_sensor.c` as of `KB_WIRE_VERSION = 3`. Supersedes
the previous version=1, msg_type 1/2-only draft of this doc.

**format :**

```
[4 bytes LE length prefix][payload bytes]

Payload types:
  msg_type=1 → kb_wire_process_state       (sensor → kbd)
  msg_type=2 → kb_wire_zone_transition      (sensor → kbd)
  msg_type=4 → kb_wire_process_exit         (sensor → kbd)
  msg_type=5 → kb_wire_containment_cmd      (kbd → sensor)
  msg_type=6 → sensitive-paths registry     (kbd → sensor)
  msg_type=7 → CPM protected-exec registry  (kbd → sensor, no sender yet)
  msg_type=8 → CWP protected-workload registry (kbd → sensor, no sender yet)
  msg_type=9 → net flow sample (sensor → kbd, exfiltration detection)
  msg_type=10 → kb_wire_containment_ack      (sensor → kbd, reply to every msg_type=5)
  msg_type=11 → kb_wire_process_counters     (sensor → kbd, per-process counters; additive)
  msg_type=12 → JIT runtimes registry        (kbd → sensor, additive; only sent when jitpolicy.yaml exists)

Every payload starts with kb_wire_header:
  uint16 magic   = 0x4B42 ("KB")
  uint8  version = 3
  uint8  msg_type
```

**msg_type = 3 is double-booked, not free**: the Go side already uses it in
two places — `kb-control-plane/internal/ipc/rules.go`'s rules payload and,
separately, an older `MsgTypeContainmentCmd` definition in
`kb-control-plane/internal/ipc/types.go`. This is a pre-existing landmine in
the Go source, not touched by this doc; `6` was the first genuinely unused
value going forward (see `kb-control-plane/internal/ipc/sensitive_paths.go`).

## Framing
Every message: `[4-byte LE uint32 length][payload of exactly that length]`.
Length covers payload only, not the 4-byte prefix.

## Magic + Version
All payloads start with `kb_wire_header` (4 bytes):
  bytes [0:1] = 0x4B, 0x42  ("KB")
  byte  [2]   = 0x03         (version — `KB_WIRE_VERSION` in `kb_bridge.h`)
  byte  [3]   = msg_type

## msg_type = 1 — ProcessState (sensor → kbd, sent every 20 events per PID)
Packed struct (`kb-core/userspace/bridge/kb_bridge.c`'s `kb_wire_process_state`), all little-endian:
```
kb_wire_header hdr        4
uint32 pid                4
uint32 ppid                4
uint32 uid                 4
char   comm[16]           16
uint64 start_time_ns       8
uint64 last_updated_ns     8
double dim_score[6]        48   // [process, syscall, privilege, file, network, memory]
double composite_score      8
double ema_score            8
double syscall_entropy_lifetime  8   // advisory only, not part of composite/ema
uint32 zone                 4   // 0=SAFE 1=SUSPICIOUS 2=BORDERLANDS
uint32 event_count          4
```
Total: 128 bytes — matches the 128B `ProcessState` figure in the root `CLAUDE.md`
and `docs/architecture/kbd-contracts.md`.

## msg_type = 2 — ZoneTransition (sensor → kbd, sent on every zone change)
Packed struct (`kb_wire_zone_transition`), all little-endian:
```
kb_wire_header hdr        4
uint32 pid                 4
uint64 start_time_ns       8   // pid-reuse guard — added in the v3 wire bump;
                                // enforcement should verify this still matches
                                // the pid's known start time before acting, since
                                // pids get reused and a stale/reused pid must not
                                // get contained by mistake.
uint32 from_zone            4
uint32 to_zone               4
double score                8
uint64 ts_ns                 8
```
Total: 40 bytes — matches the 40B `ZoneTransition` figure in the root `CLAUDE.md`.

**First-sight behaviour (kbd side, no wire change).** Alerts, audit rows and policy containment run only when `kbd`
handles a zone transition. If the first `process_state` `kbd` receives for a pid already carries a zone above SAFE and
no transition for that pid and zone was handled, `kbd` treats it as a SAFE-to-zone transition and runs the same path
(audit row, feed event, BORDERLANDS alert), except that **automatic containment is deferred**: an audited
`FIRST_SIGHT_CONTAINMENT_DEFERRED` entry records what would have been applied. Reason: replaying the attack-lab corpora
found desktop and system processes (gnome-shell, gnome-session, update-manager) among them whose rules score is
BORDERLANDS and whose transition messages were lost, so containing them would newly throttle real processes on a
rules false positive. Reason: the attack-lab corpora contain flagged processes whose first state arrived with
no preceding transition message; whether the sensor omitted it or the PID-reuse guard dropped it was not determined.
`kbd` also counts every frame its reader receives per msg_type, frames discarded for a failed payload parse, a wrong magic number or a wrong version, and accepted and closed sensor connections (`ipc.ReadFrameStats`, `Listener.Connections`), and logs them in a `[KB] ingest:` line once a minute when it changed. It also counts transitions skipped by the PID-reuse guard (`TransitionCounters`) and events or alerts discarded
because a feed subscriber's buffer was full (`FanoutDrops`), with a warning logged at most once per 10 s.

## msg_type = 4 — ProcessExit (sensor → kbd)
Packed struct (`kb_wire_process_exit`, `kb_bridge.h`), all little-endian:
```
kb_wire_header hdr        4
uint32 pid                 4
uint64 exit_time_ns        8
uint32 exit_code           4
```
Total: 20 bytes. Triggers immediate L1/L2 eviction on the Go side (see
`CHANGELOG.md`'s Process Exit Lifecycle entry) to close a PID-reuse gap.

## msg_type = 5 — ContainmentCmd (kbd → sensor, over `/run/kb/kbct.sock`)
Packed struct (`kb_wire_containment_cmd`, `kb_bridge.h`), all little-endian:
```
kb_wire_header hdr        4
uint32 pid                 4
uint32 level                4   // 0=None, 1=Cgroup, 2=Seccomp, 3=Namespace, 4=Terminate
char   reason[64]          64
```
Total: 76 bytes. `reason` is printed with `%.64s` on the C side to avoid
reading past a non-NUL-terminated string that crossed the process boundary.

## msg_type = 6 — SensitivePaths registry push (kbd → sensor)
Not a single fixed struct — a header-count-entries frame
(`apply_sensitive_paths_frame()` in `kbd_sensor.c`):
```
kb_wire_header hdr        4
uint32 count                4
char   path[64] * count    64 * count   // NUL-padded, zero-filled past the terminator
```
Merged additively into the live `kb_sensitive_paths` BPF map on top of the
compiled-in floor — the floor can never be narrowed via this push. Sent once,
at sensor connect time; not a live-reload channel.

## msg_type = 12 — JIT runtimes registry (kbd → sensor)
Operator-declared JIT runtimes (`jitpolicy.yaml`, `docs/development/jit-scoping-design.md`). Same frame shape as msg_type 6:
```
kb_wire_header hdr        4
uint32 count                4
char   path[64] * count    64 * count   // NUL-padded absolute paths, at most 64 entries
```
Semantics that differ from msg_type 6: the frame **replaces** the sensor's registry (an empty frame, `count = 0`, switches
scoping off), a frame over the bound is **rejected whole** (never truncated), and non-absolute entries are skipped with a log
line. Matching in the sensor is an exact string compare against the exec event's path.
**Ordering and compatibility (read before changing the sender):**
* kbd sends it **last** at connect, after the rules (msg 3) and sensitive-paths (msg 6) frames: the sensor's blind
  connect-time readers consume exactly those two frames and drop any other type that arrives in their place.
* The sensor reads it with a non-blocking peek-and-leave poll (`read_jit_runtimes_from_bridge`) that runs before
  `handle_incoming_containment_cmd()`.
* **Unrecognised frames on the control socket** (fixed 2026-12-04): `handle_incoming_containment_cmd()` used to drop an unknown
  frame with a fixed 256-byte `recv`, which left the tail of any longer frame (misread as the next length prefix) and swallowed
  the frame behind any shorter one, possibly a real containment command. It now consumes exactly `4 + length` bytes
  (`kb_frame_discard_head`, `kb-core/userspace/bridge/kb_frame_drain.c`), waits for a frame that has not fully arrived, and
  closes the connection when the length prefix exceeds 64 KiB (the stream is desynchronised; the sensor reconnects). Sensor
  builds from before this fix still have the old drain, which is the other reason kbd sends msg_type 12 only when the operator
  created `jitpolicy.yaml`.
* kbd sends nothing unless the operator created `jitpolicy.yaml`, so a sensor build without the reader never receives this
  frame in a default deployment. Enabling `jitpolicy.yaml` requires a sensor build that has the reader.
* Not a live-reload channel: pushed at connect, like msg_type 6.

## msg_type = 7 — CPM protected-exec registry (kbd → sensor)
Same frame shape as msg_type 6 (`kb_wire_header` + `uint32 count` + `count *`
64-byte zero-padded path keys) — see `docs/features/CPM.md` §7.4.
**C-side receiver exists; `kb-control-plane` has no sender for this yet** —
in practice no frame with this msg_type is ever sent today. Open follow-up,
tracked in `kb-core/README.md`.

## msg_type = 8 — CWP protected-workload registry (kbd → sensor)
```
kb_wire_header hdr        4
uint32 count                4
entry[count]:
  char    path[64]          64   // zero-padded
  uint8   identity_tier      1   // 0=path, 1=hash
  uint8   expected_sha256[32] 32  // zero if identity_tier=path
```
Per-entry size 97 bytes (`KB_CWP_WORKLOAD_ENTRY_SIZE`). Deliberately omits
`policy_id`/`owner_team`/`justification` (§6.2 of `docs/features/CWP.md`) —
those only feed the severity-escalated alerting pipeline, not sensor-side
enforcement. **C-side receiver exists; `kb-control-plane` has no sender for
this yet**, same open-follow-up status as msg_type 7.

## msg_type = 9 — NetFlow (sensor → kbd, sent per KB_EVT_NETWORK_CONNECT)
Packed struct (`kb_wire_net_flow`, `kb_bridge.h`), all little-endian:
```
kb_wire_header hdr        4
uint32 pid                 4
uint32 daddr                4   // destination IPv4, network byte order
uint16 dport                 2   // destination port, host byte order
uint16 _reserved              2
uint64 ts_ns                   8
```
Total: 24 bytes (4+4+4+2+2+8; an earlier revision of this line said 22, which
matched neither the field list nor `sizeof(struct kb_wire_net_flow)`). Sent from `kbd_sensor.c`'s userspace `handle_event()`
(NOT the eBPF program — added 2026-09-07 for
`docs/development/control-aads/dev-exfiltration-detection.md`'s
out-of-band beaconing/exfiltration detector, `kb-control-plane/internal/
detection/exfil.go`). Carries no byte-count field — `connect()` doesn't
have one; see that doc's fidelity-limitation note.

## msg_type = 10 — ContainmentAck (sensor → kbd, over `/run/kb/kbct.sock`)
**Transport (changed after 1.0.0):** the ack is written back on the control connection (`kbct.sock`) the command arrived on, not on the telemetry socket. Under a telemetry flood the telemetry connection's send buffer is full, so an ack written there could be delayed or lost, and a failed write used to tear the telemetry connection down. `kbct.sock` carries no bulk traffic. A missing ack still means *enforcement status unknown* (kbd fails closed: no kill, 3 s timeout), never success. Frame layout and `KB_WIRE_VERSION` are unchanged; a `kbd` accepts the ack on either listener, so a sensor built before this change (ack on `kbd.sock`) still works.
Packed struct (`kb_wire_containment_ack`, `kb_bridge.h`), all little-endian:
```
kb_wire_header hdr        4
uint32 pid                 4   // echoes the command's pid
uint32 level                4   // echoes the command's level
uint32 decision              4   // enum kb_ack_decision, below
```
Total: 16 bytes. Sent by `handle_incoming_containment_cmd()` in `kbd_sensor.c`
once per processed `msg_type = 5` command, after the CPM and CWP gates and
the `contained_pids_map` write/delete have run. The gates refuse silently
otherwise: the command frame is delivered either way, so without this reply
`kbd` cannot tell "contained" from "refused".

```
0 = APPLIED                    map entry written (level > 0) or removed (level 0)
1 = REJECT_CPM_KERNEL_THREAD   CPM.md §3.2
2 = REJECT_CPM_PID1
3 = REJECT_CPM_PROTECTED_PID
4 = REJECT_CPM_PROTECTED_EXEC
5 = REJECT_CWP_PATH            CWP.md, path tier
6 = REJECT_CWP_HASH            CWP.md, hash tier (identity verified)
7 = MAP_UPDATE_FAILED          gates passed, the bpf map operation failed
```
Any other value must be treated as "not applied". Go side:
`ipc.ContainmentAck*` in `kb-control-plane/internal/ipc/types.go`, parsed in
`wire.go` and delivered through the optional `ContainmentAckHandler`.

Consumers: `internal/enforcement/acks.go` matches an ack to a waiting
TERMINATE on `(pid, level)` (the command carries no sequence number) and
SIGKILLs only on `APPLIED`; a refusal, a missing ack (timeout, 3 s) or a
sensor that predates acks means no kill. A pid whose TERMINATE went
unanswered is locked out for 30 s so a late ack cannot be mistaken for the
answer to a newer request. `ControlPlane.OnContainmentAck` audits every
non-`APPLIED` decision as `CONTAINMENT_REFUSED_BY_SENSOR`.

Compatibility: additive. `KB_WIRE_VERSION` stays 3, the `msg_type = 5` layout
is unchanged, and a `kbd` that does not know `msg_type = 10` ignores it.

## msg_type = 11 — ProcessCounters (sensor → kbd, over `/run/kb/kbd.sock`)
Packed struct (`kb_wire_process_counters`, `kb_bridge.h`), all little-endian. Design and rationale:
`docs/development/core-control/process-counters-design.md`.
```
kb_wire_header hdr             4
uint32 pid                      4
uint64 start_time_ns            8   // PID-reuse guard, same as msg_type 1
uint64 window_end_ns            8   // clock-monotonic ns of the send
uint32 sensitive_file_count     4   // cumulative, saturating
uint32 cred_change_count        4   // cumulative, saturating
uint32 bytes_sent_kib           4   // KiB sent on AF_INET/AF_INET6 sockets; MEASURED only if flags bit0 is set, else 0 = no data
uint32 dropped_events           4   // telemetry events dropped for this pid (cumulative)
uint32 seq_signature            4   // bit0 credential access then connect, bit1 shell then connect, bit2 connect then RWX/anon-exec/cross-process write; latched
uint32 flags                    4   // bit0 = bytes_sent_kib is measured (the sensor ran KB_BYTES_SENT=1)
```
Total: 48 bytes (asserted with `_Static_assert` in `kb_bridge.h`; `parseProcessCounters` rejects anything shorter).
Sent from `kbd_sensor.c`'s userspace event path only when a counter changed, at most once per second per pid,
and flushed when the process exits. `bytes_sent_kib` comes from a kprobe on `security_socket_sendmsg` (covers `sendto`, `sendmsg`, `sendmmsg` and `write` on a socket; AF_UNIX excluded) that adds to a per-pid BPF map the sensor reads about once a second; that hook is loaded only when the sensor starts with `KB_BYTES_SENT=1` (off by default until its overhead is measured on a quiet host), nothing is sent while the bridge is down. **Compatibility:** additive,
`KB_WIRE_VERSION` stays 3, a `kbd` that does not know msg_type 11 ignores it, and a new `kbd` leaves the
schema-v5 keys absent for a sensor that never sends it. `kbd` joins the latest counters into the next
`process_state` event (`kb-control-plane/internal/controlplane/controlplane.go`) and derives `telemetry_gap`
from `dropped_events`.

## Dimension Index Map
  0 = KB_DIM_PROCESS    weight=0.20
  1 = KB_DIM_SYSCALL    weight=0.25
  2 = KB_DIM_PRIVILEGE  weight=0.20
  3 = KB_DIM_FILE       weight=0.10
  4 = KB_DIM_NETWORK    weight=0.10
  5 = KB_DIM_MEMORY     weight=0.15

## Zone Values
  0 = SAFE
  1 = SUSPICIOUS
  2 = BORDERLANDS

## Socket Paths
  /run/kb/kbd.sock   Telemetry only, sensor → kbd (msg_type 1, 2, 4, 9, 10, 11).
  /run/kb/kbct.sock  Control only, kbd → sensor (msg_type 5, 6, 7, 8) — split
                     from kbd.sock so a telemetry burst can never stall or kill
                     containment delivery. See
                     `docs/development/core-control/control-plane-catalog.md`
                     §5.3 and `kb-control-plane/internal/ipc/sockets.go`'s
                     `SocketIPC` comment.

  On disconnect: kbd_sensor reconnects automatically on next event.
  Ignores SIGPIPE (`signal(SIGPIPE, SIG_IGN)` in `kbd_sensor.c`'s `main()`)
  rather than relying on a delivered EPIPE-triggering signal to reconnect —
  a write() to a closed connection now just returns -1/EPIPE like any
  other error instead of killing the process, and reconnect logic (via
  `bridge_ensure_connected()`) picks it up from there.

  Connect-time reads (rules/sensitive-paths pushes) use a 2s `SO_RCVTIMEO`
  (`KB_BRIDGE_CONNECT_READ_TIMEOUT_SEC` / `connect_once()` in `kb_bridge.c`)
  so a push that never arrives fails fast into the compiled-in-defaults
  fallback instead of hanging the sensor at startup.

- refer these files :
    - [bridge files](../../kb-core/userspace/bridge)
    - [scoring engine](../../kb-core/userspace/behavior)
    - [scoring header](../../kb-core/include/kb_scoring.h)
