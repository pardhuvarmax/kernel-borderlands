// SPDX-License-Identifier: GPL-2.0
// KB Core — IPC bridge from kbd_sensor (C) to the Go control-plane
// daemon (Tejaswini's kbd), over a Unix domain socket.
//
// STOPGAP WIRE FORMAT: kb_ipc.proto doesn't exist yet. Rather than
// block on it, this sends a hand-packed fixed-layout struct behind
// the same function signatures a real protobuf version would use.
// When the .proto lands, only the *bodies* of kb_bridge_send_state()
// and kb_bridge_send_zone_transition() change — callers in
// kbd_sensor.c do not. Every wire struct below has a KB_WIRE_MAGIC
// + KB_WIRE_VERSION so the Go side can reject frames once it's
// switched to the real proto contract, instead of silently
// misparsing legacy bytes.

#ifndef KB_BRIDGE_H
#define KB_BRIDGE_H

#include <stdint.h>
#include <stddef.h>
#include "../../include/kb_scoring.h"

#define KB_WIRE_MAGIC    0x4B42  // "KB"
#define KB_WIRE_VERSION  3       // v3: added start_time_ns to ZoneTransition

#define KB_WIRE_MSG_PROCESS_STATE    1
#define KB_WIRE_MSG_ZONE_TRANSITION  2
#define KB_WIRE_MSG_PROCESS_EXIT     4
#define KB_WIRE_MSG_CONTAINMENT_CMD  5
// NOTE: msg_type 3 is double-booked on the Go side between the rules
// payload (kb-control-plane/internal/ipc/rules.go's msgTypeRules) and
// MsgTypeContainmentCmd (kb-control-plane/internal/ipc/types.go) — a
// pre-existing landmine, not touched here. 6 is the first genuinely
// unused value; see kb-control-plane/internal/ipc/sensitive_paths.go.
#define KB_WIRE_MSG_SENSITIVE_PATHS  6
// CPM (docs/features/CPM.md §7.4) operator-pushed protected-executable
// registry additions — same frame shape as KB_WIRE_MSG_SENSITIVE_PATHS
// (count + fixed 64-byte zero-padded path keys). C-side receiver only;
// kb-control-plane has no sender for this yet (open follow-up, tracked
// in kb-core/README.md), so in practice no frame with this msg_type
// exists on the wire today.
#define KB_WIRE_MSG_CPM_PROTECTED_EXEC  7
// CWP (docs/features/CWP.md §7.4) operator-pushed protected-workload
// registry. Entry shape: 64-byte zero-padded path + 1-byte identity_tier
// (0=path, 1=hash) + 32-byte expected SHA-256 (zero if tier=path) — see
// KB_CWP_WORKLOAD_ENTRY_SIZE in kbd_sensor.c. Deliberately omits
// policy_id/owner_team/justification (§6.2): those only feed the
// severity-escalated alerting pipeline (§9), out of scope for this pass.
// C-side receiver only; kb-control-plane has no sender for this yet
// (open follow-up, same status as KB_WIRE_MSG_CPM_PROTECTED_EXEC above).
#define KB_WIRE_MSG_CWP_WORKLOADS  8
// JIT runtimes (docs/development/jit-scoping-design.md): operator-declared executables whose routine
// anonymous-exec / RWX mappings must not escalate the behaviour state machine. kbd -> sensor, same
// frame shape as KB_WIRE_MSG_SENSITIVE_PATHS (count + 64-byte zero-padded absolute path keys). The frame
// REPLACES the registry. Applied by kb_jit_registry_apply_frame(); order-independent, because the
// connect-time blind readers apply it directly when it arrives ahead of the frame they wait for.
#define KB_WIRE_MSG_JIT_RUNTIMES  12
// Per-connection network flow sample (sensor -> kbd), sent from userspace
// (kbd_sensor.c's handle_event(), NOT the eBPF program) on every
// KB_EVT_NETWORK_CONNECT event — see docs/development/control-aads/
// dev-exfiltration-detection.md. Deliberately userspace-only: the guide
// explicitly recommends doing this analysis "out-of-band... to prevent
// adding CPU overhead to the Ring 0 sensor", so nothing in the eBPF
// program (kbd_sensor.bpf.c) changed for this — kb_unified_event already
// carried daddr/dport/ts_ns to userspace via the existing ring buffer,
// this just forwards that same connect-event data on to kbd instead of
// only using it for the local dim_score[KB_DIM_NETWORK] aggregate.
// Carries no byte-count/payload-size field: connect() events don't carry
// one, and adding real per-byte accounting would need new write()/
// sendto() tracepoint telemetry, out of scope here — kb-control-plane's
// CUSUM detector (internal/detection/exfil.go) uses connection frequency
// as its volume proxy instead, not real byte volume; see that file's
// doc comment for the accuracy trade-off this implies.
#define KB_WIRE_MSG_NET_FLOW  9
// Sensor -> kbd per-process counters (docs/development/core-control/process-counters-design.md).
// Additive: KB_WIRE_VERSION stays 3 and a kbd that does not know msg_type 11 ignores it.
// Sent at most once per second per pid, only when a counter changed, and flushed at exit.
#define KB_WIRE_MSG_PROCESS_COUNTERS  11
// Sensor -> kbd reply to every containment command (KB_WIRE_MSG_CONTAINMENT_CMD)
// it processes, over the telemetry socket (kbd.sock). Tells kbd what the
// sensor's CPM/CWP gates and the contained_pids_map write actually did, so
// kbd never has to guess from "the frame was written": the TERMINATE path
// only SIGKILLs after a KB_ACK_APPLIED for that pid. Additive: kbd versions
// that predate it ignore unknown msg_types. docs/development/core-control/
// wire-protocol.md, msg_type = 10.
#define KB_WIRE_MSG_CONTAINMENT_ACK  10

// Containment ack decision codes (kb_wire_containment_ack.decision). Keep in
// sync with ContainmentAck* in kb-control-plane/internal/ipc/types.go.
enum kb_ack_decision {
    KB_ACK_APPLIED                   = 0, // map entry written (level > 0) or removed (level 0)
    KB_ACK_REJECT_CPM_KERNEL_THREAD  = 1,
    KB_ACK_REJECT_CPM_PID1           = 2,
    KB_ACK_REJECT_CPM_PROTECTED_PID  = 3,
    KB_ACK_REJECT_CPM_PROTECTED_EXEC = 4,
    KB_ACK_REJECT_CWP_PATH           = 5,
    KB_ACK_REJECT_CWP_HASH           = 6,
    KB_ACK_MAP_UPDATE_FAILED         = 7, // gates passed, bpf map write/delete failed
};

#pragma pack(push, 1)
struct kb_wire_header {
    uint16_t magic;
    uint8_t  version;
    uint8_t  msg_type;
};

struct kb_wire_containment_cmd {
    struct kb_wire_header hdr;
    uint32_t pid;
    uint32_t level; // 0=None, 1=Cgroup, 2=Seccomp, 3=Namespace, 4=Terminate
    char reason[64];
};

struct kb_wire_process_exit {
    struct kb_wire_header hdr;
    uint32_t pid;
    uint64_t exit_time_ns;
    uint32_t exit_code;
};

struct kb_wire_containment_ack {
    struct kb_wire_header hdr;
    uint32_t pid;      // echoes the command's pid
    uint32_t level;    // echoes the command's level (0=None .. 4=Terminate)
    uint32_t decision; // enum kb_ack_decision
};

struct kb_wire_net_flow {
    struct kb_wire_header hdr;
    uint32_t pid;
    uint32_t daddr;  // destination IPv4, network byte order (matches kb_unified_event's e->daddr)
    uint16_t dport;   // destination port, host byte order (already converted in kb_unified_event)
    uint16_t _reserved;
    uint64_t ts_ns;   // clock-monotonic ns, matches e->ts_ns
};
struct kb_wire_process_counters {
    struct kb_wire_header hdr;
    uint32_t pid;
    uint64_t start_time_ns;        // PID-reuse guard, same as kb_wire_process_state
    uint64_t window_end_ns;        // clock-monotonic ns of the send
    uint32_t sensitive_file_count; // cumulative, saturating
    uint32_t cred_change_count;    // cumulative, saturating
    uint32_t bytes_sent_kib;       // bytes sent on AF_INET/AF_INET6 sockets >> 10; MEASURED only if flags bit0 is set, else 0 = no data
    uint32_t dropped_events;       // telemetry events dropped for this pid (cumulative)
    uint32_t seq_signature;        // KB_SEQSIG_* bits (kb_evidence.h)
    uint32_t flags;                // bit0 = bytes_sent_kib is measured (KB_COUNTERS_FLAG_BYTES_SENT_ACTIVE)
};
_Static_assert(sizeof(struct kb_wire_process_counters) == 48, "kb_wire_process_counters must be 48 bytes (wire-protocol.md)");
#pragma pack(pop)

// ---- connection lifecycle ----

// Connect to a Unix domain socket at sock_path (e.g. "/var/run/kbd.sock").
// Retries with exponential backoff (starting at KB_BRIDGE_RETRY_MIN_MS,
// capped at KB_BRIDGE_RETRY_MAX_MS) until either it connects or
// max_attempts is exhausted. Pass max_attempts <= 0 to retry forever
// (blocks the caller — only use that on a dedicated bridge thread).
//
// Returns a connected fd (>= 0) on success, -1 on failure/timeout.
int kb_bridge_connect(const char *sock_path, int max_attempts);

// Non-blocking single-shot connect attempt, no retry/backoff. Useful
// for callers that want to manage their own reconnect loop (e.g. the
// heartbeat/reconnect thread described in kbd_sensor.c's wiring).
int kb_bridge_try_connect(const char *sock_path);

void kb_bridge_close(int fd);

// ---- sends ----
// Both return 0 on success, -1 on error (errno set; caller should
// treat this as "connection is dead" and reconnect, not retry-send).

int kb_bridge_send_state(int fd, const kb_process_state_t *s);

int kb_bridge_send_zone_transition(int fd, uint32_t pid, uint64_t start_time_ns,
                                    kb_zone_t from, kb_zone_t to,
                                    double score, uint64_t ts_ns);

int kb_bridge_send_process_exit(int fd, uint32_t pid, uint64_t exit_time_ns, uint32_t exit_code);

int kb_bridge_send_net_flow(int fd, uint32_t pid, uint32_t daddr, uint16_t dport, uint64_t ts_ns);
int kb_bridge_send_process_counters(int fd, uint32_t pid, uint64_t start_time_ns, uint64_t window_end_ns,
                                    uint32_t sensitive_file_count, uint32_t cred_change_count,
                                    uint32_t bytes_sent_kib, uint32_t dropped_events,
                                    uint32_t seq_signature, uint32_t flags);

int kb_bridge_send_containment_ack(int fd, uint32_t pid, uint32_t level, uint32_t decision);

#define KB_BRIDGE_DEFAULT_SOCK   "/run/kb/kbd.sock"
// KB_BRIDGE_CONTROL_SOCK carries every Go -> sensor control push
// (containment commands, sensitive-path/rules pushes) — split from
// KB_BRIDGE_DEFAULT_SOCK (telemetry-only, sensor -> Go) so a
// telemetry-volume burst can never stall or kill delivery of containment
// commands. See kb-control-plane/internal/ipc/sockets.go's SocketIPC
// comment for the failure mode this split exists to avoid.
#define KB_BRIDGE_CONTROL_SOCK   "/run/kb/kbct.sock"
#define KB_BRIDGE_RETRY_MIN_MS   100
#define KB_BRIDGE_RETRY_MAX_MS   5000

#endif // KB_BRIDGE_H