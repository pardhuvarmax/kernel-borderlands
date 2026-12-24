package controlplane

import (
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/internal/logx"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/internal/audit"
	"github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/internal/detection"
	"github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/internal/enforcement"
	"github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/internal/ipc"
	"github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/internal/policy"
	"github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/internal/store"
	pb "github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

// ServiceName is the gRPC health-checking service name kbd registers
// itself under. kb-checker (Rust) must query this exact string when
// dialing /run/kb/kba.sock.
const ServiceName = "kernel-borderlands"

// storeFailureThreshold is the number of CONSECUTIVE store-write failures
// required before health status flips to NOT_SERVING. Isolated failures
// (lock contention, brief disk pressure) are expected occasionally under
// load and should not page anyone — only a real trend should.
const storeFailureThreshold = 5

type ControlPlane struct {
	pb.UnimplementedKernelBorderlandsServer
	store         *store.Store
	healthServer  *health.Server
	audit         *audit.Logger
	enforcer      *enforcement.Enforcer
	policyMu      sync.RWMutex
	policy        *policy.Engine
	policyPath    string
	workloadsPath string // docs/features/CWP.md — config/workloads.yaml by convention
	// cwpPubKey, when non-nil, requires workloadsPath to carry a valid
	// Ed25519 signature (CWP.md §4.3/§11.4, internal/ipc.VerifyWorkloadsSignature)
	// before it's trusted. nil (the default, --workloads-pubkey unset)
	// preserves the pre-existing unsigned/opt-in behavior — CWP.md's
	// signing requirement only applies once an operator has actually
	// configured a trusted key, matching CWP's own "opt-in" posture.
	cwpPubKey ed25519.PublicKey
	// cwpRegistry mirrors the entries most recently loaded from
	// workloadsPath, WITH the OwnerTeam/Justification/PolicyID metadata
	// the wire frame doesn't carry (ipc.SendCWPWorkloads drops those) —
	// used only for Go-side severity-escalated alerting (CWP.md §9,
	// severity.go), never sent anywhere itself.
	cwpRegistryMu sync.RWMutex
	cwpRegistry   []ipc.CWPWorkloadEntry
	grpc          *grpc.Server
	// grpcSocketPath is set once in Start() (from --grpc-socket/KB_GRPC_SOCKET)
	// and read by the HTTP API's /api/services health probe — a single
	// source of truth so that flag and the dashboard's connectivity check
	// can't drift apart (§2.7).
	grpcSocketPath string
	// telemetryListener (SocketIPC, kbd.sock) and controlListener
	// (SocketControl, kbct.sock) are both created once in New() and
	// started in Start(). Split so a telemetry-volume burst on the
	// sensor -> Go direction can never stall or kill delivery of
	// containment commands (Go -> sensor) — see SocketIPC's comment in
	// internal/ipc/sockets.go for the failure mode this avoids.
	telemetryListener *ipc.Listener
	controlListener   *ipc.Listener

	// observeOnly: see autoContain.
	observeOnly bool

	// allow: operator allowlist (allowlist.go); trusted-executable gated.
	allow allowlistHolder

	// comm cache — pid → comm (populated by ProcessState messages)
	commCache sync.Map

	// event fan-out
	subMu     sync.Mutex
	eventSubs []chan *pb.KBEvent

	alertMu   sync.Mutex
	alertSubs []chan *pb.Alert

	// Back-pressure accounting for the feed. fanOutEvent and fanOutAlert never block, so a subscriber whose buffer
	// is full silently loses the event; these count every such loss and drive a rate-limited warning
	// (noteFanoutDrop). Added after the latency report found the drops were invisible.
	fanoutDroppedEvents atomic.Uint64
	fanoutDroppedAlerts atomic.Uint64
	fanoutDropLogNs     atomic.Int64  // unix nanoseconds of the last warning
	fanoutDropReported  atomic.Uint64 // drops already covered by a warning

	// transitionSeen: pid -> seenTransition, the last zone transition that went through OnZoneTransition's
	// enforcement path for that process. Lets OnProcessState tell whether a process whose first state is already
	// above SAFE still needs a transition (see firstSightTransition).
	transitionSeen          sync.Map
	staleTransitionsSkipped atomic.Uint64 // transitions dropped by the PID-reuse guard
	firstSightTransitions   atomic.Uint64 // transitions synthesised for first-sight flagged processes

	// Live metrics tracking
	metricMu        sync.Mutex
	eventTimestamps []time.Time

	// Store-write health tracking — see recordStoreResult. Guards
	// storeFailureCount/storeUnhealthy since OnProcessState can be
	// called concurrently across multiple sensor connections.
	storeFailureMu    sync.Mutex
	storeFailureCount int
	storeUnhealthy    bool

	// Per-agent-ID minimum-interval throttle for SubmitAgentDecision/
	// SetContainment (BUG-012) — a buggy or compromised client looping on
	// these RPCs previously had no backpressure at all.
	rateLimitMu  sync.Mutex
	lastDecision map[string]time.Time

	// exfilDetector implements the slow-exfiltration/beaconing detector
	// from docs/development/control-aads/dev-exfiltration-detection.md —
	// see internal/detection/exfil.go and OnNetFlow below.
	exfilDetector *detection.Detector

	// lastExfilAlertMu/lastExfilAlert debounce OnNetFlow's alert per
	// (pid,daddr,dport): once a sustained beacon crosses the threshold it
	// STAYS crossed for every subsequent connect event until the
	// underlying window's stats change, so without this every single
	// connection on an already-flagged flow would re-alert/re-audit-log
	// forever — same class of flood exfilAlertMinInterval prevents that
	// the existing per-agent-ID throttle (rateLimitMu/lastDecision) above
	// prevents for SubmitAgentDecision/SetContainment.
	lastExfilAlertMu sync.Mutex
	lastExfilAlert   map[string]time.Time

	// netFlowCache remembers the most recent NetFlow (msg_type=9) sample per
	// pid so OnProcessState can attach a destination class/port to feature
	// schema v2 without any wire-contract change: daddr/dport already cross
	// the wire in NetFlowMsg, this just joins it server-side. sync.Map (not
	// the lastExfilAlert mutex-map pattern) because this is read on every
	// OnProcessState call (every 20 events per pid) but written far less
	// often (once per connect), so the read-mostly map fits better.
	netFlowCache sync.Map // pid uint32 -> netFlowSample

	// tree aggregates file/network evidence over a process's subtree for
	// the schema-v4 tree_* features; see tree.go.
	tree *treeCache

	// countersCache holds the latest per-process counters (msg_type 11) so
	// OnProcessState can attach them (schema v5). Evicted on process exit.
	countersCache sync.Map // pid uint32 -> ipc.ProcessCountersMsg

	// timingCache holds, per pid, the connect-timing entropy of its best-profiled flow (the one with the
	// most interval samples), from the beaconing detector's Observe(). Exported as timing_entropy (schema
	// v7) once a flow has detection.MinIntervalSamples deltas; absent before that.
	timingCache sync.Map // pid uint32 -> timingSample
}

// timingSample is what timingCache stores: low entropy means regular intervals (a timer loop).
type timingSample struct {
	Entropy float64
	Samples int
}

// netFlowSample is what netFlowCache stores per pid: just enough to derive
// dest_class/dest_port in OnProcessState. Not persisted; lost on restart
// like the rest of L1.
type netFlowSample struct {
	Daddr uint32
	Dport uint16
}

// destClass buckets. 0 means "no NetFlow observed yet for this pid" (the
// schema's missing-value default), matching telemetry_gap's "unknown means
// unsure" convention rather than silently implying "loopback".
const (
	destClassNone      = 0
	destClassLoopback  = 1
	destClassPrivate   = 2
	destClassLinkLocal = 3
	destClassMulticast = 4
	destClassPublic    = 5
)

// classifyDestination buckets an IPv4 destination (network byte order, as
// carried in NetFlowMsg.Daddr) into a coarse class a learned policy can use
// without memorizing specific IPs. This is intentionally coarse: it cannot
// tell a legitimate backup host from a C2 host at the same RFC1918 address,
// only the kind of destination. See datasets/attack-lab/20261031T201927 and
// CHANGELOG.md for why that distinction matters and what schema v2 still
// cannot see (destination identity, byte volume).
func classifyDestination(daddr uint32) int {
	// NetFlowMsg.Daddr keeps the original network-byte-order IP bytes, but
	// wire.go's parseNetFlow reads them with binary.LittleEndian.Uint32 (the
	// same reader used for every other uint32 field), so the resulting Go
	// value has those bytes reversed from a "normal" IPv4 numeric value.
	// LittleEndian.PutUint32 undoes that and recovers the original bytes.
	ip := destIP(daddr)
	switch {
	case ip.IsLoopback():
		return destClassLoopback
	case ip.IsPrivate():
		return destClassPrivate
	case ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast():
		return destClassLinkLocal
	case ip.IsMulticast():
		return destClassMulticast
	default:
		return destClassPublic
	}
}

// destIP recovers the IPv4 bytes from NetFlowMsg.Daddr (see the byte-order
// note in classifyDestination).
func destIP(daddr uint32) net.IP {
	b := make(net.IP, 4)
	binary.LittleEndian.PutUint32(b, daddr)
	return b
}

// exfilAlertMinInterval is how often OnNetFlow will re-alert on the same
// already-flagged (pid,daddr,dport) flow. Not configurable today — a
// fixed, conservative re-alert cadence is enough to keep the alert
// stream/audit log usable without losing the "still ongoing" signal
// entirely.
const exfilAlertMinInterval = 5 * time.Minute

// rulesPath points at rules.yaml (docs/development/core-control/
// dynamic-rules.md) — pass "" to disable the dynamic-rules push entirely
// (sensor uses its compiled-in default rules, same as any push failure).
// workloadsPath points at workloads.yaml (docs/features/CWP.md) — pass ""
// to disable CWP entirely. Unlike policyPath, a missing or invalid
// workloads file is never fatal to daemon startup (same posture as
// policy.New's own missing-file handling) — it's logged and CWP simply
// has nothing registered until a valid file exists and ReloadWorkloads
// (or a restart) picks it up.
// workloadsPubKeyPath, if non-empty, points at an Ed25519 public key
// (CWP.md §4.3/§11.4) that workloadsPath must be validly signed against —
// see ipc.LoadEd25519PublicKey for accepted encodings. Empty preserves
// the pre-existing unsigned-CWP behavior.
func New(dbPath, policyPath, rulesPath, workloadsPath, workloadsPubKeyPath string) (*ControlPlane, error) {
	s, err := store.New(dbPath)
	if err != nil {
		return nil, err
	}

	// ADR-1 cold-start recovery: L1 is volatile (in-process memory), so on
	// every fresh start we rebuild it from the last durable L2 (SQLite)
	// state *before* the eBPF ingestion hook goes live. Without this, a
	// restart would make VerifyStartTime miss on every already-tracked PID
	// until a fresh ProcessState message arrived for it.
	if err := s.Restore(); err != nil {
		log.Printf("[KB] L1 restore failed: %v — starting with empty cache", err)
	}

	p, err := policy.New(policyPath)
	if err != nil {
		return nil, err
	}

	var cwpPubKey ed25519.PublicKey
	if workloadsPubKeyPath != "" {
		cwpPubKey, err = ipc.LoadEd25519PublicKey(workloadsPubKeyPath)
		if err != nil {
			return nil, fmt.Errorf("cwp workloads pubkey: %w", err)
		}
		log.Printf("[KB] CWP: signature verification enabled (%s)", workloadsPubKeyPath)
	}

	// Build cp first (handler must exist before NewListener so it can be
	// passed as the MessageHandler), then wire the enforcer to the listener.
	cp := &ControlPlane{
		tree:           newTreeCache(),
		observeOnly:    os.Getenv("KB_OBSERVE_ONLY") == "1",
		store:          s,
		audit:          audit.New(s.DB()),
		policy:         p,
		policyPath:     policyPath,
		workloadsPath:  workloadsPath,
		cwpPubKey:      cwpPubKey,
		healthServer:   health.NewServer(),
		lastDecision:   make(map[string]time.Time),
		exfilDetector:  detection.NewDetector(detection.DefaultEntropyThreshold),
		lastExfilAlert: make(map[string]time.Time),
	}

	// NewListener records the socket path and stores cp as the MessageHandler.
	// The UDS socket is NOT bound here — binding happens inside Listen(), which
	// is called by Start(). This keeps New() safe to call in test environments
	// where /run/kb/ may not exist.
	//
	// Two listeners: telemetryListener (kbd.sock) only ever receives from
	// the sensor via cp's MessageHandler methods below; controlListener
	// (kbct.sock) is the one actually used to push containment commands
	// and sensitive-path additions out to the sensor. cp is registered as
	// the MessageHandler on both, but controlListener's ReadLoop will just
	// block on reads since the sensor never writes anything back on that
	// connection — same idle-until-close behavior telemetryListener
	// already tolerates today, just on the other side. The one exception:
	// the sensor writes CONTAINMENT_ACK replies back on this connection
	// (kept off kbd.sock so a telemetry flood cannot delay them).
	telemetryListener, err := ipc.NewListener(ipc.GetSocketPath(), cp)
	if err != nil {
		return nil, fmt.Errorf("ipc telemetry listener: %w", err)
	}
	cp.telemetryListener = telemetryListener

	controlListener, err := ipc.NewListener(ipc.GetControlSocketPath(), cp)
	if err != nil {
		return nil, fmt.Errorf("ipc control listener: %w", err)
	}
	cp.controlListener = controlListener
	controlListener.SetSensitivePaths(p.SensitivePaths())
	controlListener.SetRulesPath(rulesPath)
	initialWorkloads := cp.loadWorkloadsOrEmpty(workloadsPath)
	cp.cwpRegistry = initialWorkloads
	controlListener.SetCWPWorkloads(initialWorkloads)

	// Enforcer routes containment commands to the C sensor via the control listener.
	cp.enforcer = enforcement.NewEnforcer(controlListener, s)
	// Go-side CWP gate for TERMINATE reads the same registry the severity logic uses.
	cp.enforcer.SetCWPSource(cp.cwpRegistrySnapshot)

	return cp, nil
}

// Start begins serving. httpAddr and grpcSocketPath come from cmd/kbd's
// --http-addr/--grpc-socket cobra flags (§2.7) — callers that want the old
// env-var-only behavior can still compute these from KB_HTTP_BIND/
// KB_GRPC_SOCKET before calling Start, same as cmd/kbd's flag defaults do.
func (cp *ControlPlane) Start(httpAddr, grpcSocketPath string) error {
	// SSH is no longer served in-process (see docs/development/core-control/
	// control-plane-catalog.md §2.11) — remote operator access to kb-tui now
	// goes through a real, OS-managed sshd instance with ForceCommand
	// exec'ing /usr/local/bin/kb-tui directly, entirely outside kbd's
	// process tree. See deploy/systemd/sshd@kb-operator.service and
	// deploy/ssh/sshd_config.d/kb-operator.conf.

	// Use the listeners constructed in New() — do NOT call NewListener again.
	go cp.logIngestSummaryLoop()
	go func() {
		if err := cp.telemetryListener.Listen(); err != nil {
			log.Fatalf("[KB] IPC telemetry: %v", err)
		}
	}()
	go func() {
		if err := cp.controlListener.Listen(); err != nil {
			log.Fatalf("[KB] IPC control: %v", err)
		}
	}()

	if grpcSocketPath == "" {
		grpcSocketPath = ipc.SocketGRPC
	}
	cp.grpcSocketPath = grpcSocketPath
	lis, err := listenUnix(grpcSocketPath)
	if err != nil {
		return fmt.Errorf("grpc uds listen: %w", err)
	}

	cp.grpc = grpc.NewServer()
	registerHealthService(cp.grpc, cp.healthServer)
	pb.RegisterKernelBorderlandsServer(cp.grpc, cp)

	go func() {
		log.Println("[KB] gRPC on unix://" + grpcSocketPath)
		if err := cp.grpc.Serve(lis); err != nil {
			log.Printf("[KB] grpc Serve exited: %v", err)
		}
	}()

	// Start HTTP API & SSE server for web dashboard. Loopback-only by
	// default (BUG-001) — remote dashboard access requires explicitly
	// opting in via --http-addr/KB_HTTP_BIND, e.g. "0.0.0.0:8080".
	if httpAddr == "" {
		httpAddr = "127.0.0.1:8080"
	}
	go func() {
		if err := cp.StartHTTPServer(httpAddr); err != nil {
			log.Printf("[KB] HTTP server failed: %v", err)
		}
	}()

	// One-shot startup tamper check: if the audit chain was already broken
	// before kbd came up (e.g. rows edited/deleted directly in SQLite),
	// operators need to know immediately — but a possibly-already-broken
	// audit trail shouldn't stop the daemon from doing its job, so this
	// is a loud warning, not log.Fatal.
	if ok, count, err := cp.audit.VerifyChain(); ok {
		log.Printf("[KB] audit log hash chain verified intact (%d entries)", count)
	} else {
		log.Printf("[KB] WARNING: audit log hash chain is BROKEN (verified %d entries before break: %v) — audit_log may have been tampered with", count, err)
	}

	if cp.observeOnly {
		log.Println("[KB] WARNING: KB_OBSERVE_ONLY=1 — policy-driven containment (BORDERLANDS throttle, auto_terminate, exfil auto-namespace) is DISABLED; detections are audited as OBSERVE_ONLY_WOULD_*. Operator and agent containment still work. Unset it for normal protection.")
	}
	log.Println("[KB] Control plane ready")
	return nil
}

// reloadPolicyFromDisk re-reads policy.yaml from the path kbd was started
// with, builds a fresh policy.Engine, and atomically swaps it in under
// policyMu. Also re-pushes the (possibly changed) sensitive_paths list to
// the sensor over kbct.sock, mirroring what New() does on first load.
// Called from the ReloadPolicy gRPC handler (grpc.go).
func (cp *ControlPlane) reloadPolicyFromDisk() (bool, string, error) {
	p, err := policy.New(cp.policyPath)
	if err != nil {
		return false, "", fmt.Errorf("reload policy: %w", err)
	}

	cp.policyMu.Lock()
	cp.policy = p
	cp.policyMu.Unlock()

	if cp.controlListener != nil {
		cp.controlListener.SetSensitivePaths(p.SensitivePaths())
	}

	msg := fmt.Sprintf("reloaded policy from %s", cp.policyPath)
	log.Printf("[KB] %s", msg)
	return true, msg, nil
}

// loadWorkloadsOrEmpty reads workloadsPath (docs/features/CWP.md) and
// returns its entries, or nil if the path is empty, the file doesn't
// exist, fails to parse, or (when cp.cwpPubKey is configured) fails
// signature verification — CWP is opt-in and a missing/bad config file is
// never fatal to daemon startup, same posture as policy.New's own
// missing-file handling. Signature failure is treated the same way as a
// parse failure: log and return nil, never a partially-trusted registry
// (CWP.md §4.1's "retains the previous known-good snapshot" principle —
// at startup there IS no previous snapshot, so "nil" is the correct
// known-good state to fall back to, not the untrusted file's contents).
func (cp *ControlPlane) loadWorkloadsOrEmpty(workloadsPath string) []ipc.CWPWorkloadEntry {
	if workloadsPath == "" {
		return nil
	}
	if cp.cwpPubKey != nil {
		data, err := os.ReadFile(workloadsPath)
		if err != nil {
			log.Printf("[KB] CWP: no workloads loaded from %s: %v", workloadsPath, err)
			return nil
		}
		if err := ipc.VerifyWorkloadsSignature(data, cp.cwpPubKey); err != nil {
			log.Printf("[KB] CWP: SECURITY EVENT — %s failed signature verification, not loading: %v", workloadsPath, err)
			return nil
		}
	}
	entries, err := ipc.LoadWorkloadsYAML(workloadsPath)
	if err != nil {
		log.Printf("[KB] CWP: no workloads loaded from %s: %v", workloadsPath, err)
		return nil
	}
	log.Printf("[KB] CWP: loaded %d protected workload(s) from %s", len(entries), workloadsPath)
	return entries
}

// reloadWorkloadsFromDisk re-reads workloads.yaml and broadcasts the
// result to every currently-connected sensor — see ipc.Listener's
// BroadcastCWPWorkloads for why this is a genuinely live push, unlike
// reloadPolicyFromDisk above. Called from the ReloadWorkloads gRPC
// handler (grpc.go).
func (cp *ControlPlane) reloadWorkloadsFromDisk() (int, string, error) {
	if cp.workloadsPath == "" {
		return 0, "", fmt.Errorf("no --workloads path configured")
	}
	if cp.cwpPubKey != nil {
		data, err := os.ReadFile(cp.workloadsPath)
		if err != nil {
			return 0, "", fmt.Errorf("reload workloads: %w", err)
		}
		if err := ipc.VerifyWorkloadsSignature(data, cp.cwpPubKey); err != nil {
			return 0, "", fmt.Errorf("reload workloads: signature verification failed, keeping previous registry: %w", err)
		}
	}
	entries, err := ipc.LoadWorkloadsYAML(cp.workloadsPath)
	if err != nil {
		return 0, "", fmt.Errorf("reload workloads: %w", err)
	}
	cp.cwpRegistryMu.Lock()
	cp.cwpRegistry = entries
	cp.cwpRegistryMu.Unlock()
	if cp.controlListener != nil {
		cp.controlListener.SetCWPWorkloads(entries)
		if err := cp.controlListener.BroadcastCWPWorkloads(); err != nil {
			// Not fatal to the reload itself — the registry is updated
			// for future connections either way (pushConnectTimeFrames);
			// this only means no sensor is connected right now to push to
			// live, or the push to at least one failed.
			log.Printf("[KB] CWP: broadcast to connected sensors failed: %v", err)
		}
	}
	msg := fmt.Sprintf("reloaded %d workload(s) from %s", len(entries), cp.workloadsPath)
	log.Printf("[KB] %s", msg)
	return len(entries), msg, nil
}

// Stop shuts down the daemon. grpcSocketPath must match whatever was passed
// to Start (same §2.7 flag-threading as Start) so the stale-socket cleanup
// below removes the right file.
func (cp *ControlPlane) Stop(grpcSocketPath string) {
	// Flip to NOT_SERVING *before* tearing anything else down, so any
	// in-flight health probe from kb-checker gets an honest answer
	// instead of a connection-refused/hang.
	if cp.healthServer != nil {
		cp.healthServer.SetServingStatus(ServiceName, healthpb.HealthCheckResponse_NOT_SERVING)
	}
	cp.grpc.GracefulStop()
	if grpcSocketPath == "" {
		grpcSocketPath = ipc.SocketGRPC
	}
	os.Remove(grpcSocketPath) // best-effort cleanup so next start doesn't hit a stale file
	cp.store.Close()
	// Signal both IPC accept loops to stop.
	if cp.telemetryListener != nil {
		close(cp.telemetryListener.Done)
	}
	if cp.controlListener != nil {
		close(cp.controlListener.Done)
	}
}

// listenUnix binds a UDS listener at path, clearing any stale socket file
// left behind by a previous run, and sets 0660 permissions per the
// ownership table (root:root, group-readable/writable for kb-checker).
func listenUnix(path string) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("removing stale socket %s: %w", path, err)
	}
	lis, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		lis.Close()
		return nil, fmt.Errorf("chmod socket %s: %w", path, err)
	}
	return lis, nil
}

// registerHealthService wires the standard gRPC health-checking protocol
// onto an existing server pair and marks it SERVING. Extracted so it can
// be exercised in tests without binding a real socket.
func registerHealthService(grpcServer *grpc.Server, hs *health.Server) {
	healthpb.RegisterHealthServer(grpcServer, hs)
	hs.SetServingStatus(ServiceName, healthpb.HealthCheckResponse_SERVING)
	log.Printf("[KB] gRPC health service registered, status=SERVING for %q", ServiceName)
}

// onCriticalDependencyLost flips health status to NOT_SERVING immediately
// when something the control plane depends on to function correctly goes
// down — e.g. the last connected sensor drops off the IPC socket, or a
// store write starts failing. This gives kb-checker an honest signal
// right away instead of waiting until Stop() is called, which only
// covers deliberate shutdown, not degraded-but-still-running states.
func (cp *ControlPlane) onCriticalDependencyLost(reason string) {
	log.Printf("[KB] critical dependency lost, marking NOT_SERVING: %s", reason)
	cp.healthServer.SetServingStatus(ServiceName, healthpb.HealthCheckResponse_NOT_SERVING)
}

// onDependencyRecovered flips health status back to SERVING once a
// previously-lost dependency (see onCriticalDependencyLost) is confirmed
// healthy again.
func (cp *ControlPlane) onDependencyRecovered() {
	cp.healthServer.SetServingStatus(ServiceName, healthpb.HealthCheckResponse_SERVING)
}

// recordStoreResult tracks CONSECUTIVE store-write outcomes and flips
// gRPC health status only when a real trend emerges, not on isolated
// failures. Call this after every store write on the hot path (currently
// just OnProcessState's UpsertProcessState call).
//
// Recovery is intentionally simple for now: a single success after
// crossing the failure threshold clears the unhealthy state immediately
// (asymmetric — fail-fast at storeFailureThreshold, recover-fast at 1).
// This errs on the safe side (staying NOT_SERVING slightly longer than
// strictly necessary) rather than requiring a separate, more complex
// consecutive-success counter. Revisit if this proves too twitchy in
// practice — start simple, tune from real failure data.
func (cp *ControlPlane) recordStoreResult(err error) {
	cp.storeFailureMu.Lock()
	defer cp.storeFailureMu.Unlock()

	if err != nil {
		cp.storeFailureCount++
		if cp.storeFailureCount == storeFailureThreshold && !cp.storeUnhealthy {
			cp.storeUnhealthy = true
			cp.onCriticalDependencyLost(fmt.Sprintf(
				"store: %d consecutive write failures, last error: %v",
				cp.storeFailureCount, err))
		}
		return
	}

	cp.storeFailureCount = 0
	if cp.storeUnhealthy {
		cp.storeUnhealthy = false
		cp.onDependencyRecovered()
	}
}

// chatter rate-limits per-event log lines (one per key per 5 s, with a
// suppressed count) so a telemetry flood cannot flood the journal.
// Security-relevant lines deliberately do not use it.
var chatter = logx.New(5*time.Second, 4096)

// ── MessageHandler (called by IPC listener) ──

func (cp *ControlPlane) OnProcessState(msg *ipc.ProcessStateMsg) {
	cp.recordEventTime()
	cp.commCache.Store(msg.PID, msg.Comm)

	_, known := cp.store.GetProcessState(msg.PID) // before the upsert: is this the first state kbd sees for the pid?
	err := cp.store.UpsertProcessState(msg)
	if err != nil {
		chatter.Printf("store", "[KB] store: %v", err)
	}
	cp.recordStoreResult(err)

	// Feature schema v7 (kb-aads/features/schema.py): every field below is a
	// value the sensor/kbd actually computed for this process, so a learned
	// policy can be trained and served on the same inputs. Keep the keys in
	// sync with that file. The legacy dim_syscall/dim_privilege/composite/
	// zone/uid keys stay for existing consumers.
	md := map[string]string{
		"feature_schema": "7",
		"zone":           ipc.KBZone(msg.Zone).String(),
		"composite":      fmt.Sprintf("%.2f", msg.CompositeScore),
		"dim_syscall":    fmt.Sprintf("%.2f", msg.DimScore[ipc.DimCount-5]),
		"dim_privilege":  fmt.Sprintf("%.2f", msg.DimScore[2]),
		"uid":            fmt.Sprintf("%d", msg.UID),
		"event_count":    fmt.Sprintf("%d", msg.EventCount),
	}
	for i, name := range ipc.DimNames {
		md["dim_"+name] = fmt.Sprintf("%.2f", msg.DimScore[i])
	}
	// dest_class/dest_port: new in schema v2, derived server-side from the
	// most recent NetFlow sample (msg_type=9) for this pid — no wire-contract
	// change, see classifyDestination's doc comment and
	// docs/development/control-aads/learned-policy-retraining.md §3b.
	// destClassNone (0, the schema's missing-value default) if this pid has
	// made no connection kbd has seen yet.
	if v, ok := cp.netFlowCache.Load(msg.PID); ok {
		nf := v.(netFlowSample)
		md["dest_class"] = fmt.Sprintf("%d", classifyDestination(nf.Daddr))
		md["dest_port"] = fmt.Sprintf("%d", nf.Dport)
		// dest_known (schema v3): 1 if the destination is in policy.yaml
		// known_destinations. Identity on top of the class; it does not
		// change any enforcement decision.
		cp.policyMu.RLock()
		known := cp.policy.IsKnownDestination(destIP(nf.Daddr))
		cp.policyMu.RUnlock()
		md["dest_known"] = "0"
		if known {
			md["dest_known"] = "1"
		}
	} else {
		md["dest_class"] = fmt.Sprintf("%d", destClassNone)
		md["dest_port"] = "0"
		md["dest_known"] = "0"
	}
	// tree_* (schema v4): highest file/network dimension across this
	// process's parent and siblings, and the lower of the two. See tree.go.
	chainCfg := cp.exfilChainConfig()
	if chainCfg.Enabled {
		cp.tree.SetFileMin(chainCfg.FileMin)
	}
	tf, tn, tb := cp.tree.Update(msg)
	if chainCfg.Enabled {
		cp.maybeExfilChain(msg.PID)
	}
	md["tree_dim_file"] = fmt.Sprintf("%.2f", tf)
	md["tree_dim_network"] = fmt.Sprintf("%.2f", tn)
	md["tree_file_net"] = fmt.Sprintf("%.2f", tb)
	// Schema v5: sensor-side counters (msg_type 11), when this pid has sent any.
	// A sensor that never sends them (older build) leaves the keys absent, which
	// the schema reads as its documented defaults. telemetry_gap is MEASURED:
	// 1 once the sensor reported dropped events for this pid, else 0.
	if v, ok := cp.countersCache.Load(msg.PID); ok {
		c := v.(ipc.ProcessCountersMsg)
		md["sensitive_file_count"] = fmt.Sprintf("%d", c.SensitiveFileCount)
		md["cred_change_count"] = fmt.Sprintf("%d", c.CredChangeCount)
		md["dropped_events"] = fmt.Sprintf("%d", c.DroppedEvents)
		md["seq_cred_then_connect"] = boolStr(c.SeqSignature&ipc.SeqSigCredThenConnect != 0)
		md["seq_shell_then_connect"] = boolStr(c.SeqSignature&ipc.SeqSigShellThenConnect != 0)
		md["seq_connect_then_memexec"] = boolStr(c.SeqSignature&ipc.SeqSigConnectThenMemExec != 0)
		md["telemetry_gap"] = boolStr(c.DroppedEvents > 0)
		// bytes_sent_kib (schema v6) only when the sensor says it measured it; otherwise the key is
		// absent (no data), never a fake zero.
		if c.Flags&ipc.CountersFlagBytesSentActive != 0 {
			md["bytes_sent_kib"] = fmt.Sprintf("%d", c.BytesSentKiB)
		}
	}
	// timing_entropy (schema v7): regularity of this process's connect intervals, once profiled.
	if v, ok := cp.timingCache.Load(msg.PID); ok {
		md["timing_entropy"] = fmt.Sprintf("%.3f", v.(timingSample).Entropy)
	}
	cp.fanOutEvent(&pb.KBEvent{
		Pid:        msg.PID,
		Ppid:       msg.PPID,
		Comm:       msg.Comm,
		EventType:  "process_state",
		ScoreDelta: float32(msg.EMAScore),
		Timestamp:  int64(msg.LastUpdatedNs),
		Metadata:   md,
	})
	cp.firstSightTransition(msg, known)
}

// seenTransition is what transitionSeen remembers per pid.
type seenTransition struct {
	StartTimeNs uint64
	To          ipc.KBZone
}

// firstSightTransition makes a process whose FIRST state is already above SAFE go through the same audit, feed and
// alert path as any other zone entry (automatic containment is deferred, see handleZoneTransition). Alerts and policy
// containment run only in OnZoneTransition, and the
// corpora show flagged processes (48 of 385 flagged attack executions, 5 of them first seen in BORDERLANDS) whose
// first state arrived with no preceding zone-transition message: they were never audited, alerted or contained.
// Whether the sensor omits the message or the PID-reuse guard drops it was not determined; this closes the gap on
// the kbd side either way. If a transition for this pid and zone was already handled it does nothing.
func (cp *ControlPlane) firstSightTransition(msg *ipc.ProcessStateMsg, known bool) {
	if known || msg.Zone == ipc.ZoneSafe {
		return
	}
	if v, ok := cp.transitionSeen.Load(msg.PID); ok {
		if t := v.(seenTransition); t.StartTimeNs == msg.StartTimeNs && t.To == msg.Zone {
			return
		}
	}
	cp.firstSightTransitions.Add(1)
	cp.handleZoneTransition(&ipc.ZoneTransitionMsg{
		PID: msg.PID, StartTimeNs: msg.StartTimeNs, FromZone: ipc.ZoneSafe, ToZone: msg.Zone,
		Score: msg.EMAScore, TsNs: msg.LastUpdatedNs,
	}, true)
}

// OnProcessCounters implements ipc.ProcessCountersHandler (msg_type 11).
func (cp *ControlPlane) OnProcessCounters(msg *ipc.ProcessCountersMsg) {
	cp.countersCache.Store(msg.PID, *msg)
}

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func (cp *ControlPlane) OnProcessExit(msg *ipc.ProcessExitMsg) {
	// Delete volatile cache entries to prevent PID reuse vulnerabilities
	cp.commCache.Delete(msg.PID)
	cp.netFlowCache.Delete(msg.PID)
	cp.tree.Exit(msg.PID) // keeps contributing to its ancestors briefly; see tree.go
	cp.countersCache.Delete(msg.PID)
	cp.timingCache.Delete(msg.PID)
	cp.transitionSeen.Delete(msg.PID)

	// Push exit details to L2 DB
	if err := cp.store.TerminateProcessState(msg.PID, msg.ExitTimeNs, msg.ExitCode); err != nil {
		chatter.Printf("storeterm", "[KB] store term: %v", err)
	}
	chatter.Printf("exit", "[KB] Process PID=%d terminated (Code: %d)", msg.PID, msg.ExitCode)
}

// maxTimingEntropyForConfidence is log2(5) — the ceiling for
// CalculateTimingEntropy's 5-bin distribution (max entropy = a uniform
// spread across all 5 bins) — used only to map entropy onto a rough
// 0-1 confidence figure for the alert, not a detection threshold itself.
const maxTimingEntropyForConfidence = 2.3219

// OnContainmentAck receives the sensor's reply to a containment command
// (wire-protocol.md, msg_type 10). A Contain call waiting on a TERMINATE gets
// it first; every refusal is also audited, because CPM.md §2.5 requires that
// each blocked containment be observable (the sensor itself only prints it).
func (cp *ControlPlane) OnContainmentAck(msg *ipc.ContainmentAckMsg) {
	waited := cp.enforcer.OnContainmentAck(msg)
	if msg.Decision == ipc.ContainmentAckApplied {
		return
	}
	reason := ipc.AckDecisionString(msg.Decision)
	log.Printf("[KB] Sensor did not apply containment level %d to PID %d: %s (awaited=%v)", msg.Level, msg.PID, reason, waited)
	cp.audit.Log(
		"CONTAINMENT_REFUSED_BY_SENSOR",
		fmt.Sprintf("pid=%d level=%d", msg.PID, msg.Level),
		"SENSOR",
		reason,
	)
}

// OnNetFlow feeds one connect-event sample into the slow-exfiltration/
// beaconing detector (docs/development/control-aads/
// dev-exfiltration-detection.md, internal/detection/exfil.go) and raises
// an alert when both its timing-entropy and CUSUM signals agree. See
// exfil.go's package doc comment for the byte-volume-vs-connection-
// frequency fidelity trade-off this detector runs under.
func (cp *ControlPlane) OnNetFlow(msg *ipc.NetFlowMsg) {
	cp.netFlowCache.Store(msg.PID, netFlowSample{Daddr: msg.Daddr, Dport: msg.Dport})

	if chainCfg := cp.exfilChainConfig(); chainCfg.Enabled && cp.unvouchedDest(msg.Daddr, chainCfg) {
		cp.tree.SetFileMin(chainCfg.FileMin)
		cp.tree.NoteUnvouchedDest(msg.PID)
		cp.maybeExfilChain(msg.PID)
	}

	result := cp.exfilDetector.Observe(msg.PID, msg.Daddr, msg.Dport, msg.TsNs)
	if result.SampleCount >= detection.MinIntervalSamples {
		if v, ok := cp.timingCache.Load(msg.PID); !ok || v.(timingSample).Samples <= result.SampleCount {
			cp.timingCache.Store(msg.PID, timingSample{Entropy: result.Entropy, Samples: result.SampleCount})
		}
	}
	if !result.Beacon {
		return
	}

	flowKey := fmt.Sprintf("%d:%d:%d", msg.PID, msg.Daddr, msg.Dport)
	now := time.Now()
	cp.lastExfilAlertMu.Lock()
	if last, ok := cp.lastExfilAlert[flowKey]; ok && now.Sub(last) < exfilAlertMinInterval {
		cp.lastExfilAlertMu.Unlock()
		return
	}
	cp.lastExfilAlert[flowKey] = now
	cp.lastExfilAlertMu.Unlock()

	comm := ""
	if v, ok := cp.commCache.Load(msg.PID); ok {
		comm = v.(string)
	}

	log.Printf("[KB] EXFIL_BEACON_SUSPECTED PID=%d COMM=%s entropy=%.3f cusum_exceeded=%v samples=%d",
		msg.PID, comm, result.Entropy, result.CUSUMExceeded, result.SampleCount)

	severity := "HIGH" // base tier for a statistical beaconing suspicion, not yet a confirmed BORDERLANDS classification
	alert := &pb.Alert{
		AlertId:    fmt.Sprintf("alert-exfil-%d-%d", msg.PID, msg.TsNs),
		AlertType:  "EXFIL_BEACON_SUSPECTED",
		Pid:        msg.PID,
		Comm:       comm,
		Confidence: float32(1.0 - result.Entropy/maxTimingEntropyForConfidence),
		Severity:   severity,
		Timestamp:  int64(msg.TsNs),
		Evidence: []string{
			fmt.Sprintf("timing_entropy=%.3f", result.Entropy),
			fmt.Sprintf("cusum_exceeded=%v", result.CUSUMExceeded),
			fmt.Sprintf("daddr=%d dport=%d", msg.Daddr, msg.Dport),
		},
	}

	// Process context (docs/development/beacon-context-gate-design.md). Only evaluated, and only added to the
	// alert, when the operator turned beacon_needs_context on, so the default alert is byte-for-byte unchanged.
	needCtx := false
	ctxOK := true
	ctxNote := ""
	if cfg := cp.exfilChainConfig(); cfg.BeaconNeedsContext {
		needCtx = true
		hasFile, fileDim := cp.tree.FileEvidence(msg.PID, cfg.FileMin)
		unvouched := cp.unvouchedDest(msg.Daddr, cfg)
		ctxOK = hasFile && unvouched
		ctxNote = fmt.Sprintf("tree_file_evidence=%v tree_file_dim=%.1f dest_unvouched=%v", hasFile, fileDim, unvouched)
		alert.Evidence = append(alert.Evidence,
			fmt.Sprintf("tree_file_evidence=%v", hasFile),
			fmt.Sprintf("tree_file_dim=%.1f", fileDim),
			fmt.Sprintf("dest_unvouched=%v", unvouched))
	}

	if m, matched := findCWPMatch(cp.cwpRegistrySnapshot(), comm); matched {
		escalated := escalateSeverity(severity)
		alert.Severity = escalated
		alert.ProtectedWorkload = true
		alert.OwnerTeam = m.OwnerTeam
		alert.Justification = m.Justification
		alert.PolicyId = m.PolicyID
		severity = escalated
	}
	cp.fanOutAlert(alert)

	cp.audit.Log("EXFIL_BEACON_SUSPECTED",
		fmt.Sprintf("pid=%d comm=%s daddr=%d dport=%d", msg.PID, comm, msg.Daddr, msg.Dport),
		"SYSTEM_AUTO", fmt.Sprintf("entropy=%.3f cusum_exceeded=%v severity=%s", result.Entropy, result.CUSUMExceeded, severity))

	cp.policyMu.RLock()
	autoNamespace := cp.policy.AutoNamespaceOnExfilBeacon(comm)
	cp.policyMu.RUnlock()
	if autoNamespace && needCtx && !ctxOK {
		// The comm opted into automatic containment, but the beacon has no corroborating process context: it
		// matches a heartbeat on timing and nothing else. The alert stands; the enforcement is withheld.
		log.Printf("[KB] EXFIL_BEACON containment withheld PID=%d COMM=%s (%s)", msg.PID, comm, ctxNote)
		cp.audit.Log("EXFIL_BEACON_CONTAIN_WITHHELD",
			fmt.Sprintf("pid=%d comm=%s daddr=%d dport=%d", msg.PID, comm, msg.Daddr, msg.Dport),
			"SYSTEM_AUTO", ctxNote)
		return
	}
	if autoNamespace {
		cp.autoContain(msg.PID, comm, pb.ContainmentLevel_NAMESPACE, "exfil:beaconing_detected",
			"NAMESPACE_CONTAIN", "policy:auto_namespace_on_exfil_beacon=true")
	}
}

// exfilChainConfig snapshots the tree-level exfiltration-chain settings under the policy lock (they can change on
// `kbctl policy reload`).
func (cp *ControlPlane) exfilChainConfig() policy.ExfilChainConfig {
	cp.policyMu.RLock()
	defer cp.policyMu.RUnlock()
	return cp.policy.ExfilChain()
}

// unvouchedDest reports whether a connection destination counts as network evidence for the exfiltration chain:
// not in policy known_destinations, not unspecified, and not loopback unless the policy includes loopback.
func (cp *ControlPlane) unvouchedDest(daddr uint32, cfg policy.ExfilChainConfig) bool {
	ip := destIP(daddr)
	if ip.IsUnspecified() || (ip.IsLoopback() && !cfg.IncludeLoopback) {
		return false
	}
	cp.policyMu.RLock()
	known := cp.policy.IsKnownDestination(ip)
	cp.policyMu.RUnlock()
	return !known
}

// maybeExfilChain raises EXFIL_CHAIN_SUSPECTED once per incident when the process tree rooted at pid shows
// secret-file evidence and a connection to an unvouched destination (docs/development/exfil-chain-detection-design.md).
// It is an alert, never a zone change; automatic NAMESPACE containment happens only for a comm that opted in with
// auto_namespace_on_exfil_chain, through autoContain (allowlist and KB_OBSERVE_ONLY honoured).
func (cp *ControlPlane) maybeExfilChain(pid uint32) {
	fire, ev := cp.tree.CheckChain(pid)
	if !fire {
		return
	}
	comm := ""
	if v, ok := cp.commCache.Load(pid); ok {
		comm = v.(string)
	}
	dest := "unknown"
	if v, ok := cp.netFlowCache.Load(pid); ok {
		nf := v.(netFlowSample)
		dest = fmt.Sprintf("%s:%d", destIP(nf.Daddr), nf.Dport)
	}
	severity := "HIGH"
	alert := &pb.Alert{
		AlertId:    fmt.Sprintf("alert-exfilchain-%d-%d", pid, time.Now().UnixNano()),
		AlertType:  "EXFIL_CHAIN_SUSPECTED",
		Pid:        pid,
		Comm:       comm,
		Confidence: 0.6, // fixed: file-plus-network evidence is also produced by ordinary work (backups, ssh, git)
		Severity:   severity,
		Timestamp:  time.Now().UnixNano(),
		Evidence: []string{
			fmt.Sprintf("tree_file_dim=%.1f", ev.FileDim),
			fmt.Sprintf("file_evidence_before_connect=%s", ev.FileBeforeDest),
			fmt.Sprintf("last_dest=%s", dest),
			fmt.Sprintf("tree_nodes=%d", ev.TreeNodes),
		},
	}
	if m, matched := findCWPMatch(cp.cwpRegistrySnapshot(), comm); matched {
		alert.Severity = escalateSeverity(severity)
		alert.ProtectedWorkload = true
		alert.OwnerTeam = m.OwnerTeam
		alert.Justification = m.Justification
		alert.PolicyId = m.PolicyID
		severity = alert.Severity
	}
	log.Printf("[KB] EXFIL_CHAIN_SUSPECTED PID=%d COMM=%s tree_file_dim=%.1f order=%s dest=%s",
		pid, comm, ev.FileDim, ev.FileBeforeDest, dest)
	cp.fanOutAlert(alert)
	cp.audit.Log("EXFIL_CHAIN_SUSPECTED", fmt.Sprintf("pid=%d comm=%s dest=%s", pid, comm, dest), "SYSTEM_AUTO",
		fmt.Sprintf("tree_file_dim=%.1f file_evidence_before_connect=%s tree_nodes=%d severity=%s",
			ev.FileDim, ev.FileBeforeDest, ev.TreeNodes, severity))

	cp.policyMu.RLock()
	auto := cp.policy.AutoNamespaceOnExfilChain(comm)
	cp.policyMu.RUnlock()
	if auto {
		cp.autoContain(pid, comm, pb.ContainmentLevel_NAMESPACE, "exfil:chain_suspected",
			"NAMESPACE_CONTAIN", "policy:auto_namespace_on_exfil_chain=true")
	}
}

// observeOnly is set by KB_OBSERVE_ONLY=1 (read once in New). In that mode kbd
// still scores, alerts and audits, but applies NO policy-driven containment:
// the zone-BORDERLANDS CGROUP throttle, policy auto_terminate and the
// exfil auto-NAMESPACE are replaced by an OBSERVE_ONLY_WOULD_<ACTION> audit
// entry. Explicit calls (operator SetContainment/dashboard/kbctl and agent
// SubmitAgentDecision) are NOT affected. Intended for lab telemetry capture,
// where automatic response would truncate the behaviour being recorded, and as
// the "shadow" stage before enabling a learned policy.
//
// autoContain applies one policy-driven containment (or, observe-only, records
// that it would have) and writes the matching audit entry. The audit entry
// names what actually happened: it never claims a throttle in observe-only mode.
func (cp *ControlPlane) autoContain(pid uint32, comm string, level pb.ContainmentLevel, reason, auditAction, auditReason string) {
	subject := fmt.Sprintf("pid=%d comm=%s", pid, comm)
	if reason, exe, ok := cp.allowlisted(pid, comm); ok {
		// Suppresses AUTOMATIC containment only; the zone change was already
		// recorded and reported, and this entry makes the exemption auditable.
		cp.audit.Log("ALLOWLIST_EXEMPT_"+auditAction, subject, "SYSTEM_AUTO",
			fmt.Sprintf("allowlisted (%s; exe=%s); not applied: %s (level=%s)", reason, exe, auditReason, level))
		return
	}
	if cp.observeOnly {
		cp.audit.Log("OBSERVE_ONLY_WOULD_"+auditAction, subject, "SYSTEM_AUTO",
			fmt.Sprintf("%s (level=%s, not applied: KB_OBSERVE_ONLY=1)", auditReason, level))
		return
	}
	cp.enforcer.Contain(pid, uint32(level), reason)
	cp.audit.Log(auditAction, subject, "SYSTEM_AUTO", auditReason)
}

func (cp *ControlPlane) OnZoneTransition(msg *ipc.ZoneTransitionMsg) {
	cp.handleZoneTransition(msg, false)
}

// handleZoneTransition is OnZoneTransition's body. deferContainment is true only for a transition kbd synthesised
// for a process first seen already above SAFE (firstSightTransition): audit, feed event and BORDERLANDS alert run as
// usual, but automatic containment is NOT applied; an audit entry records what would have been done. Reason: replaying
// the attack-lab corpora showed such processes include desktop and system processes (gnome-shell, gnome-session,
// update-manager) that the rules score as BORDERLANDS and whose transition messages were lost, so enabling
// containment for them would newly throttle real processes on a rules false positive.
func (cp *ControlPlane) handleZoneTransition(msg *ipc.ZoneTransitionMsg, deferContainment bool) {
	cp.recordEventTime()
	comm := ""
	if v, ok := cp.commCache.Load(msg.PID); ok {
		comm = v.(string)
	}

	chatter.Printf(fmt.Sprintf("zone:%d", msg.PID), "[KB] Zone PID=%d COMM=%s %s→%s score=%.1f",
		msg.PID, comm, msg.FromZone, msg.ToZone, msg.Score)

	// PID-reuse guard — L1-backed, ~30-50ns per ADR-1.
	ok, err := cp.store.VerifyStartTime(msg.PID, msg.StartTimeNs)
	if err != nil {
		chatter.Printf("verify", "[KB] start_time verify: %v — allowing", err)
	} else if !ok {
		cp.staleTransitionsSkipped.Add(1)
		chatter.Printf("stale", "[KB] PID=%d start_time mismatch — stale transition, skipping enforcement", msg.PID)
		return
	}
	cp.transitionSeen.Store(msg.PID, seenTransition{StartTimeNs: msg.StartTimeNs, To: msg.ToZone})

	cp.store.InsertZoneTransition(msg, comm)
	cp.audit.LogZoneTransition(msg, comm)

	if msg.ToZone == ipc.ZoneBorderlands {
		severity := classifySeverity(msg.Score)
		alert := &pb.Alert{
			AlertId:    fmt.Sprintf("alert-%d-%d", msg.PID, msg.TsNs),
			AlertType:  "BORDERLANDS_ENTRY",
			Pid:        msg.PID,
			Comm:       comm,
			Confidence: float32(msg.Score / 100.0),
			Severity:   severity,
			Timestamp:  int64(msg.TsNs),
			Evidence: []string{
				fmt.Sprintf("ema_score=%.1f", msg.Score),
				fmt.Sprintf("from=%s", msg.FromZone),
			},
		}

		// CWP.md §9: escalate severity one tier and surface policy
		// metadata whenever the alerting process matches a CWP-registered
		// workload (see findCWPMatch's doc comment for the basename-match
		// caveat this Go-side check carries, distinct from the real
		// path-resolved kernel-side CWP enforcement gate).
		if m, matched := findCWPMatch(cp.cwpRegistrySnapshot(), comm); matched {
			escalated := escalateSeverity(severity)
			alert.Severity = escalated
			alert.ProtectedWorkload = true
			alert.OwnerTeam = m.OwnerTeam
			alert.Justification = m.Justification
			alert.PolicyId = m.PolicyID
			log.Printf("[CWP] Protected Workload Alert — ESCALATED PID=%d COMM=%s Executable=%s PolicyID=%d Owner=%s RawSeverity=%s EscalatedSeverity=%s",
				msg.PID, comm, m.Path, m.PolicyID, m.OwnerTeam, severity, escalated)
			cp.audit.Log("CWP_ALERT_ESCALATED",
				fmt.Sprintf("pid=%d comm=%s executable=%s policy_id=%d", msg.PID, comm, m.Path, m.PolicyID),
				"SYSTEM_AUTO", fmt.Sprintf("raw_severity=%s escalated_severity=%s owner_team=%s", severity, escalated, m.OwnerTeam))
		}

		cp.fanOutAlert(alert)

		cp.policyMu.RLock()
		autoTerminate := cp.policy.AutoTerminate(comm)
		cp.policyMu.RUnlock()
		if deferContainment {
			would := "CGROUP_THROTTLE"
			if autoTerminate {
				would = "AUTO_TERMINATE"
			}
			cp.audit.Log("FIRST_SIGHT_CONTAINMENT_DEFERRED", fmt.Sprintf("pid=%d comm=%s", msg.PID, comm), "SYSTEM_AUTO",
				fmt.Sprintf("zone=BORDERLANDS first seen without a transition message; automatic containment not applied (would be %s)", would))
		} else if autoTerminate {
			cp.autoContain(msg.PID, comm, pb.ContainmentLevel_TERMINATE, "policy:auto_terminate=true",
				"AUTO_TERMINATE", "policy:auto_terminate=true")
		} else {
			cp.autoContain(msg.PID, comm, pb.ContainmentLevel_CGROUP, "zone=BORDERLANDS",
				"CGROUP_THROTTLE", "zone=BORDERLANDS")
		}
	}

	ztMeta := map[string]string{
		"from_zone": msg.FromZone.String(),
		"to_zone":   msg.ToZone.String(),
	}
	// Consumers (swarm, operators, lab labels) see the TRUE zone plus the
	// context that this is an allowlisted, verified system binary.
	if reason, _, ok := cp.allowlisted(msg.PID, comm); ok {
		ztMeta["allowlisted"] = reason
	}
	cp.fanOutEvent(&pb.KBEvent{
		Pid:        msg.PID,
		Comm:       comm,
		EventType:  "zone_transition",
		ScoreDelta: float32(msg.Score),
		Timestamp:  int64(msg.TsNs),
		Metadata:   ztMeta,
	})
}

// fanOutDropLogInterval bounds the "subscriber buffer full" warning so a sustained overload cannot flood the journal.
const fanOutDropLogInterval = 10 * time.Second

func (cp *ControlPlane) fanOutEvent(e *pb.KBEvent) {
	cp.subMu.Lock()
	defer cp.subMu.Unlock()
	for _, ch := range cp.eventSubs {
		select {
		case ch <- e:
		default:
			cp.noteFanoutDrop(&cp.fanoutDroppedEvents)
		}
	}
}

func (cp *ControlPlane) fanOutAlert(a *pb.Alert) {
	cp.alertMu.Lock()
	defer cp.alertMu.Unlock()
	for _, ch := range cp.alertSubs {
		select {
		case ch <- a:
		default:
			cp.noteFanoutDrop(&cp.fanoutDroppedAlerts)
		}
	}
}

// noteFanoutDrop counts one event or alert discarded because a subscriber's buffer was full and, at most once per
// fanOutDropLogInterval, logs how many were lost since the previous warning. Non-blocking by design: it adds two
// atomic operations to the discard path and never waits.
func (cp *ControlPlane) noteFanoutDrop(counter *atomic.Uint64) {
	counter.Add(1)
	now := time.Now().UnixNano()
	last := cp.fanoutDropLogNs.Load()
	if now-last < fanOutDropLogInterval.Nanoseconds() || !cp.fanoutDropLogNs.CompareAndSwap(last, now) {
		return
	}
	ev, al := cp.fanoutDroppedEvents.Load(), cp.fanoutDroppedAlerts.Load()
	since := ev + al - cp.fanoutDropReported.Swap(ev+al)
	log.Printf("[KB] WARNING: event feed subscriber buffer full: %d dropped since the last warning (%d events, %d alerts since start); a slow consumer is losing data",
		since, ev, al)
}

// ingestSummaryInterval is how often logIngestSummaryLoop considers writing its line.
const ingestSummaryInterval = 60 * time.Second

// logIngestSummaryLoop writes one line a minute, only when it differs from the previous one, with every counter that
// says whether messages are being lost between the sensor and the feed. It exists so that a capture's journal can answer
// "did kbd receive the transition?" (internal latency report, finding on missing zone transitions).
func (cp *ControlPlane) logIngestSummaryLoop() {
	t := time.NewTicker(ingestSummaryInterval)
	defer t.Stop()
	var last string
	for {
		select {
		case <-cp.telemetryListener.Done:
			return
		case <-t.C:
		}
		if line := cp.ingestSummary(); line != last {
			log.Printf("[KB] ingest: %s", line)
			last = line
		}
	}
}

// IngestStats is every counter that says whether messages are being lost between the sensor and the event feed.
// It backs both the `[KB] ingest:` log line and GET /api/ingest, so the two cannot disagree.
type IngestStats struct {
	ReceivedState       uint64 `json:"received_state"`
	ReceivedTransition  uint64 `json:"received_transition"`
	ReceivedExit        uint64 `json:"received_exit"`
	ReceivedNetflow     uint64 `json:"received_netflow"`
	ReceivedCounters    uint64 `json:"received_counters"`
	ParseFailed         uint64 `json:"discarded_parse_failed"`
	BadMagic            uint64 `json:"discarded_bad_magic"`
	VersionMismatch     uint64 `json:"discarded_version_mismatch"`
	StaleTransitions    uint64 `json:"discarded_stale_transitions"`
	FanoutEvents        uint64 `json:"discarded_fanout_events"`
	FanoutAlerts        uint64 `json:"discarded_fanout_alerts"`
	FirstSightTransions uint64 `json:"first_sight_transitions"`
	SensorConnects      uint64 `json:"sensor_connects"`
	SensorDisconnects   uint64 `json:"sensor_disconnects"`
}

// IngestStats reads the counters; each is an independent atomic read, so the set is not a single snapshot.
func (cp *ControlPlane) IngestStats() IngestStats {
	fs := ipc.ReadFrameStats()
	stale, first := cp.TransitionCounters()
	evDrops, alDrops := cp.FanoutDrops()
	connects, disconnects := cp.telemetryListener.Connections()
	failed := uint64(0)
	for _, n := range fs.ParseFailed {
		failed += n
	}
	return IngestStats{
		ReceivedState: fs.Received[ipc.WireMsgProcessState], ReceivedTransition: fs.Received[ipc.WireMsgZoneTransition],
		ReceivedExit: fs.Received[ipc.MsgTypeProcessExit], ReceivedNetflow: fs.Received[ipc.WireMsgNetFlow],
		ReceivedCounters: fs.Received[ipc.MsgTypeProcessCounters],
		ParseFailed:      failed, BadMagic: fs.BadMagic, VersionMismatch: fs.VersionMismatch, StaleTransitions: stale,
		FanoutEvents: evDrops, FanoutAlerts: alDrops, FirstSightTransions: first,
		SensorConnects: connects, SensorDisconnects: disconnects,
	}
}

func (cp *ControlPlane) ingestSummary() string {
	st := cp.IngestStats()
	return fmt.Sprintf("received state=%d transition=%d exit=%d netflow=%d counters=%d | discarded parse_failed=%d bad_magic=%d version_mismatch=%d stale_transitions=%d fanout_events=%d fanout_alerts=%d | first_sight_transitions=%d | sensor connects=%d disconnects=%d",
		st.ReceivedState, st.ReceivedTransition, st.ReceivedExit, st.ReceivedNetflow, st.ReceivedCounters,
		st.ParseFailed, st.BadMagic, st.VersionMismatch, st.StaleTransitions, st.FanoutEvents, st.FanoutAlerts,
		st.FirstSightTransions, st.SensorConnects, st.SensorDisconnects)
}

// FanoutDrops returns the number of events and alerts discarded since start because a subscriber's buffer was full.
func (cp *ControlPlane) FanoutDrops() (events, alerts uint64) {
	return cp.fanoutDroppedEvents.Load(), cp.fanoutDroppedAlerts.Load()
}

// TransitionCounters returns the number of zone transitions dropped by the PID-reuse guard and the number
// synthesised for processes first seen already above SAFE.
func (cp *ControlPlane) TransitionCounters() (staleSkipped, firstSight uint64) {
	return cp.staleTransitionsSkipped.Load(), cp.firstSightTransitions.Load()
}

func (cp *ControlPlane) recordEventTime() {
	cp.metricMu.Lock()
	defer cp.metricMu.Unlock()
	cp.eventTimestamps = append(cp.eventTimestamps, time.Now())

	// Keep last 10 seconds
	cutoff := time.Now().Add(-10 * time.Second)
	idx := 0
	for i, t := range cp.eventTimestamps {
		if t.After(cutoff) {
			idx = i
			break
		}
	}
	if idx > 0 {
		cp.eventTimestamps = cp.eventTimestamps[idx:]
	}
}

func (cp *ControlPlane) GetEventsPerSecond() float64 {
	cp.metricMu.Lock()
	defer cp.metricMu.Unlock()

	cutoff := time.Now().Add(-10 * time.Second)
	count := 0
	for _, t := range cp.eventTimestamps {
		if t.After(cutoff) {
			count++
		}
	}
	return float64(count) / 10.0
}
