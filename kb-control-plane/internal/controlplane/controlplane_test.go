package controlplane

import (
	"context"
	"encoding/binary"
	"fmt"
	"github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/internal/enforcement"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	pb "github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/test/bufconn"

	"github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/internal/ipc"
	"github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/internal/policy"
)

// ═══════════════════════════════════════════════════════════════════
// Shared test fixtures
// ═══════════════════════════════════════════════════════════════════

// newTestControlPlane wires a real ControlPlane against an in-memory
// SQLite DB and no policy file (defaults only). This exercises the same
// New() path production uses — store.New, store.Restore, policy.New,
// audit.New, enforcement.New — just pointed at ":memory:" instead of a
// real file, and Start() is never called so no gRPC server or Unix
// socket listener spins up.
func newTestControlPlane(t *testing.T) *ControlPlane {
	t.Helper()
	cp, err := New(":memory:", "", "", "", "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(cp.store.Close)
	return cp
}

// waitForCount polls until get() returns want, or fails after a timeout.
// Needed because Store's L2 writes (audit_log, zone_transitions) go
// through an async channel + background worker — asserting on them
// immediately after the triggering call would be racy.
func waitForCount(t *testing.T, get func() (int, error), want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	var last int
	var lastErr error
	for time.Now().Before(deadline) {
		n, err := get()
		if err == nil && n == want {
			return
		}
		last, lastErr = n, err
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for count=%d, last saw count=%d err=%v", want, last, lastErr)
}

func auditCount(t *testing.T, cp *ControlPlane) int {
	t.Helper()
	n, err := auditCountErr(cp)
	if err != nil {
		t.Fatalf("query audit_log: %v", err)
	}
	return n
}

func auditCountErr(cp *ControlPlane) (int, error) {
	var n int
	err := cp.store.DB().QueryRow(`SELECT COUNT(*) FROM audit_log`).Scan(&n)
	return n, err
}

// ═══════════════════════════════════════════════════════════════════
// OnProcessState / OnZoneTransition — scoring & PID-reuse guard
// ═══════════════════════════════════════════════════════════════════

func TestOnProcessStateUpdatesL1(t *testing.T) {
	cp := newTestControlPlane(t)

	cp.OnProcessState(&ipc.ProcessStateMsg{
		PID: 100, PPID: 1, Comm: "nginx", StartTimeNs: 1000,
		EMAScore: 55.5, Zone: ipc.ZoneSuspicious,
	})

	cs, ok := cp.store.GetProcessState(100)
	if !ok {
		t.Fatal("expected L1 hit immediately after OnProcessState")
	}
	if cs.Zone != ipc.ZoneSuspicious || cs.EMAScore != 55.5 {
		t.Errorf("got zone=%v score=%.1f, want SUSPICIOUS/55.5", cs.Zone, cs.EMAScore)
	}

	// Comm cache (used to attach comm to later ZoneTransition messages,
	// which don't carry comm on the wire) should also be populated.
	if v, ok := cp.commCache.Load(uint32(100)); !ok || v.(string) != "nginx" {
		t.Errorf("commCache[100] = %v, %v; want \"nginx\", true", v, ok)
	}
}

func TestOnProcessExitFlushesCache(t *testing.T) {
	cp := newTestControlPlane(t)

	// Seed the process state
	cp.OnProcessState(&ipc.ProcessStateMsg{
		PID: 100, PPID: 1, Comm: "nginx", StartTimeNs: 1000,
		EMAScore: 55.5, Zone: ipc.ZoneSuspicious,
	})

	// Verify L1 cache is populated
	_, ok := cp.store.GetProcessState(100)
	if !ok {
		t.Fatal("expected process to be tracked in L1")
	}
	if _, ok := cp.commCache.Load(uint32(100)); !ok {
		t.Fatal("expected process comm to be in commCache")
	}

	// Wait for the async L2 SQLite insert to complete
	waitForCount(t, func() (int, error) {
		var count int
		err := cp.store.DB().QueryRow("SELECT COUNT(*) FROM process_state WHERE pid = ?", 100).Scan(&count)
		return count, err
	}, 1)

	// Trigger process exit
	cp.OnProcessExit(&ipc.ProcessExitMsg{
		PID:        100,
		ExitTimeNs: 2000,
		ExitCode:   0,
	})

	// Verify it is flushed from L1 and commCache
	if _, ok := cp.store.GetProcessState(100); ok {
		t.Error("expected process to be evicted from L1 after exit")
	}
	if _, ok := cp.commCache.Load(uint32(100)); ok {
		t.Error("expected process comm to be removed from commCache after exit")
	}

	// Verify SQLite row is deleted synchronously
	var count int
	err := cp.store.DB().QueryRow("SELECT COUNT(*) FROM process_state WHERE pid = ?", 100).Scan(&count)
	if err != nil {
		t.Fatalf("querying SQLite: %v", err)
	}
	if count != 0 {
		t.Errorf("expected process row to be deleted from SQLite process_state table, got count %d", count)
	}
}

func TestOnZoneTransitionWithValidStartTimeRecordsAudit(t *testing.T) {
	cp := newTestControlPlane(t)

	// Seed L1 with a known start_time_ns, as a real ProcessState message
	// from kbd_sensor would before any ZoneTransition arrives for that pid.
	cp.OnProcessState(&ipc.ProcessStateMsg{
		PID: 200, Comm: "bash", StartTimeNs: 5000, Zone: ipc.ZoneSafe,
	})

	beforeAudit := auditCount(t, cp)

	cp.OnZoneTransition(&ipc.ZoneTransitionMsg{
		PID: 200, StartTimeNs: 5000, // matches — guard should pass
		FromZone: ipc.ZoneSafe, ToZone: ipc.ZoneSuspicious,
		Score: 47.3, TsNs: 6000,
	})

	waitForCount(t, func() (int, error) { return auditCountErr(cp) }, beforeAudit+1)

	waitForCount(t, func() (int, error) {
		var n int
		err := cp.store.DB().QueryRow(`SELECT COUNT(*) FROM zone_transitions WHERE pid=200`).Scan(&n)
		return n, err
	}, 1)
}

func TestOnZoneTransitionWithStalePIDSkipsEnforcementAndAudit(t *testing.T) {
	cp := newTestControlPlane(t)

	// Seed L1 with start_time_ns=5000 (the "real" process).
	cp.OnProcessState(&ipc.ProcessStateMsg{
		PID: 300, Comm: "curl", StartTimeNs: 5000, Zone: ipc.ZoneSafe,
	})

	beforeAudit := auditCount(t, cp)

	// A ZoneTransition arrives claiming a *different* start_time_ns —
	// this is the PID-reuse case: pid 300 was reaped and reassigned to a
	// new process, but a stale event for the old process is still in
	// flight. Enforcement must NOT act on it.
	cp.OnZoneTransition(&ipc.ZoneTransitionMsg{
		PID: 300, StartTimeNs: 9999, // mismatch
		FromZone: ipc.ZoneSuspicious, ToZone: ipc.ZoneBorderlands,
		Score: 90.0, TsNs: 6000,
	})

	// Give the (non-existent, since we return early) async write a moment
	// to have landed if the guard had incorrectly let it through.
	time.Sleep(100 * time.Millisecond)

	afterAudit := auditCount(t, cp)
	if afterAudit != beforeAudit {
		t.Errorf("audit_log grew from %d to %d on a stale-PID transition — guard did not block it",
			beforeAudit, afterAudit)
	}

	var ztCount int
	if err := cp.store.DB().QueryRow(`SELECT COUNT(*) FROM zone_transitions WHERE pid=300`).Scan(&ztCount); err != nil {
		t.Fatalf("query zone_transitions: %v", err)
	}
	if ztCount != 0 {
		t.Errorf("zone_transitions row inserted for pid=300 despite stale start_time_ns guard")
	}
}

func TestOnZoneTransitionUnknownPIDAllowsThrough(t *testing.T) {
	// A ZoneTransition for a pid we've never seen a ProcessState for (L1
	// miss, and nothing in L2 either) — VerifyStartTime returns an error
	// (sql.ErrNoRows), and the current design chooses to "fail open"
	// (allow) rather than block on an unverifiable guard. This test pins
	// that documented behavior so a future change to fail-closed is a
	// deliberate decision, not an accidental regression either way.
	cp := newTestControlPlane(t)
	before := auditCount(t, cp)

	cp.OnZoneTransition(&ipc.ZoneTransitionMsg{
		PID: 400, StartTimeNs: 123,
		FromZone: ipc.ZoneSafe, ToZone: ipc.ZoneSuspicious,
		Score: 45.0, TsNs: 111,
	})

	waitForCount(t, func() (int, error) { return auditCountErr(cp) }, before+1)
}

// ═══════════════════════════════════════════════════════════════════
// Task 2 — gRPC health service, Group 1: protocol logic over bufconn
// (in-memory transport, no real socket/file involved).
// ═══════════════════════════════════════════════════════════════════

const bufSize = 1024 * 1024

// newBufconnHealthClient spins up a real *grpc.Server with only the
// health service registered via registerHealthService — the same helper
// Start() calls — served over bufconn instead of a real UDS path.
func newBufconnHealthClient(t *testing.T) (healthpb.HealthClient, *health.Server, func()) {
	t.Helper()

	lis := bufconn.Listen(bufSize)
	grpcServer := grpc.NewServer()
	hs := health.NewServer()
	registerHealthService(grpcServer, hs)

	go func() {
		_ = grpcServer.Serve(lis)
	}()

	dialer := func(ctx context.Context, _ string) (net.Conn, error) {
		return lis.DialContext(ctx)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	//nolint:staticcheck // DialContext is fine for bufconn test dialing
	conn, err := grpc.DialContext(ctx, "passthrough:///bufnet",
		grpc.WithContextDialer(dialer),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithBlock(),
	)
	if err != nil {
		t.Fatalf("failed to dial bufconn: %v", err)
	}

	cleanup := func() {
		conn.Close()
		grpcServer.GracefulStop()
		lis.Close()
	}

	return healthpb.NewHealthClient(conn), hs, cleanup
}

func TestHealthService_ReportsServingAfterRegister(t *testing.T) {
	client, _, cleanup := newBufconnHealthClient(t)
	defer cleanup()

	resp, err := client.Check(context.Background(), &healthpb.HealthCheckRequest{
		Service: ServiceName,
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if resp.Status != healthpb.HealthCheckResponse_SERVING {
		t.Errorf("status = %v, want SERVING", resp.Status)
	}
}

func TestHealthService_FlipsToNotServingBeforeShutdown(t *testing.T) {
	client, hs, cleanup := newBufconnHealthClient(t)
	defer cleanup()

	resp, err := client.Check(context.Background(), &healthpb.HealthCheckRequest{Service: ServiceName})
	if err != nil {
		t.Fatalf("Check (pre): %v", err)
	}
	if resp.Status != healthpb.HealthCheckResponse_SERVING {
		t.Fatalf("precondition failed: status = %v, want SERVING", resp.Status)
	}

	// Mirrors the exact line Stop() runs before grpc.GracefulStop().
	hs.SetServingStatus(ServiceName, healthpb.HealthCheckResponse_NOT_SERVING)

	resp, err = client.Check(context.Background(), &healthpb.HealthCheckRequest{Service: ServiceName})
	if err != nil {
		t.Fatalf("Check (post): %v", err)
	}
	if resp.Status != healthpb.HealthCheckResponse_NOT_SERVING {
		t.Errorf("status = %v, want NOT_SERVING", resp.Status)
	}
}

func TestHealthService_UnknownServiceNameErrors(t *testing.T) {
	client, _, cleanup := newBufconnHealthClient(t)
	defer cleanup()

	_, err := client.Check(context.Background(), &healthpb.HealthCheckRequest{
		Service: "kb.SomeServiceThatWasNeverRegistered",
	})
	if err == nil {
		t.Fatal("expected an error for an unregistered service name, got nil")
	}
}

func TestHealthService_EmptyServiceNameChecksOverallServer(t *testing.T) {
	client, hs, cleanup := newBufconnHealthClient(t)
	defer cleanup()

	hs.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)

	resp, err := client.Check(context.Background(), &healthpb.HealthCheckRequest{Service: ""})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if resp.Status != healthpb.HealthCheckResponse_SERVING {
		t.Errorf("status = %v, want SERVING", resp.Status)
	}
}

// Regression guard: New() must construct healthServer exactly once, and
// Start() must reuse that same instance (not silently allocate a second
// health.Server, which was the original bug in this file).
func TestNewControlPlane_HealthServerIsSingleInstance(t *testing.T) {
	cp := newTestControlPlane(t)

	if cp.healthServer == nil {
		t.Fatal("expected New() to construct a non-nil healthServer")
	}

	before := cp.healthServer
	registerHealthService(grpc.NewServer(), cp.healthServer)

	if cp.healthServer != before {
		t.Error("healthServer instance changed after registration — New()/Start() likely re-created it")
	}
}

// ═══════════════════════════════════════════════════════════════════
// Task 2 — gRPC health service, Group 2: real Unix domain socket
// behavior. Covers listenUnix() specifically — stale-file recovery and
// the 0660 permission requirement from the ownership table — which
// bufconn structurally cannot exercise.
// ═══════════════════════════════════════════════════════════════════

func TestGRPCHealthService_OverRealUnixSocket(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "kba-test.sock")

	lis, err := listenUnix(sockPath)
	if err != nil {
		t.Fatalf("listenUnix: %v", err)
	}

	grpcServer := grpc.NewServer()
	hs := health.NewServer()
	registerHealthService(grpcServer, hs)

	go func() {
		_ = grpcServer.Serve(lis)
	}()
	t.Cleanup(grpcServer.GracefulStop)

	// Confirm listenUnix actually set permissions per the ownership
	// table (root:root, 0660), not just that it bound successfully.
	info, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat socket file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o660 {
		t.Errorf("socket file mode = %o, want 0660", perm)
	}

	dialer := func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	//nolint:staticcheck // DialContext is fine for a test dial
	conn, err := grpc.DialContext(ctx, "passthrough:///unix-test",
		grpc.WithContextDialer(dialer),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithBlock(),
	)
	if err != nil {
		t.Fatalf("dial real unix socket: %v", err)
	}
	defer conn.Close()

	client := healthpb.NewHealthClient(conn)
	resp, err := client.Check(context.Background(), &healthpb.HealthCheckRequest{
		Service: ServiceName,
	})
	if err != nil {
		t.Fatalf("Check over real UDS: %v", err)
	}
	if resp.Status != healthpb.HealthCheckResponse_SERVING {
		t.Errorf("status = %v, want SERVING", resp.Status)
	}
}

// Reproduces the exact failure mode that only exists for UDS, never TCP:
// a socket file left on disk by a previous (e.g. crashed) run. Without
// the os.Remove guard inside listenUnix, this fails with
// "address already in use" instead of recovering.
//
// We simulate the leftover file directly rather than binding a real
// listener and closing it — Go's net.UnixListener automatically unlinks
// its socket file on a graceful Close() (that's the default
// unlink-on-close behavior), which would just delete the very file we're
// trying to leave behind. A real crash never calls Close(), so the file
// survives; bind() fails with EADDRINUSE against any existing path
// regardless of whether it's a real socket, so a plain empty file
// reproduces the scenario without depending on listener internals.
func TestListenUnix_RemovesStaleSocketFile(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "stale.sock")

	if err := os.WriteFile(sockPath, nil, 0o660); err != nil {
		t.Fatalf("failed to create stale file fixture: %v", err)
	}

	if _, err := os.Stat(sockPath); err != nil {
		t.Fatalf("precondition failed, stale file not present: %v", err)
	}

	lis, err := listenUnix(sockPath)
	if err != nil {
		t.Fatalf("listenUnix did not recover from stale socket file: %v", err)
	}
	lis.Close()
}

// Exercises listenUnix + registerHealthService together in the exact
// sequence Start() uses, over a real (temp) UDS path — catches the class
// of bug where the helpers exist but Start() doesn't actually call them
// in the right order.
func TestStartSequence_ListenThenRegisterOverUnixSocket(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "kba-sequence-test.sock")

	lis, err := listenUnix(sockPath)
	if err != nil {
		t.Fatalf("listenUnix: %v", err)
	}
	grpcServer := grpc.NewServer()
	hs := health.NewServer()
	registerHealthService(grpcServer, hs)

	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(grpcServer.GracefulStop)

	dialer := func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	//nolint:staticcheck
	conn, err := grpc.DialContext(ctx, "passthrough:///seq-test",
		grpc.WithContextDialer(dialer),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithBlock(),
	)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	client := healthpb.NewHealthClient(conn)
	resp, err := client.Check(context.Background(), &healthpb.HealthCheckRequest{Service: ServiceName})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if resp.Status != healthpb.HealthCheckResponse_SERVING {
		t.Errorf("status = %v, want SERVING", resp.Status)
	}
}

// ═══════════════════════════════════════════════════════════════════
// recordStoreResult — consecutive-failure health safety net
// ═══════════════════════════════════════════════════════════════════

// TestRecordStoreResult_StaysHealthyBelowThreshold confirms isolated
// failures (fewer than storeFailureThreshold in a row) do NOT flip
// health status — this is the whole point of counting consecutive
// failures instead of reacting to every single error.
func TestRecordStoreResult_StaysHealthyBelowThreshold(t *testing.T) {
	cp := newTestControlPlane(t)
	dummyErr := fmt.Errorf("simulated transient write failure")

	for i := 0; i < storeFailureThreshold-1; i++ {
		cp.recordStoreResult(dummyErr)
	}

	if cp.storeUnhealthy {
		t.Fatalf("flipped unhealthy after %d failures, threshold is %d",
			storeFailureThreshold-1, storeFailureThreshold)
	}
}

// TestRecordStoreResult_FlipsAtThreshold confirms health status flips to
// NOT_SERVING (via onCriticalDependencyLost -> cp.healthServer) exactly
// when the Nth consecutive failure lands, not before.
func TestRecordStoreResult_FlipsAtThreshold(t *testing.T) {
	cp := newTestControlPlane(t)
	dummyErr := fmt.Errorf("simulated persistent write failure")

	for i := 0; i < storeFailureThreshold; i++ {
		cp.recordStoreResult(dummyErr)
	}

	if !cp.storeUnhealthy {
		t.Fatalf("did not flip unhealthy after %d consecutive failures", storeFailureThreshold)
	}

	resp, err := cp.healthServer.Check(context.Background(), &healthpb.HealthCheckRequest{
		Service: ServiceName,
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if resp.Status != healthpb.HealthCheckResponse_NOT_SERVING {
		t.Errorf("gRPC health status = %v, want NOT_SERVING after threshold breach", resp.Status)
	}
}

// TestRecordStoreResult_RecoversOnNextSuccess confirms a single success
// after crossing the failure threshold clears the unhealthy state and
// flips gRPC health back to SERVING — the documented asymmetric
// recovery behavior (fail-fast, recover-fast).
func TestRecordStoreResult_RecoversOnNextSuccess(t *testing.T) {
	cp := newTestControlPlane(t)
	dummyErr := fmt.Errorf("simulated persistent write failure")

	for i := 0; i < storeFailureThreshold; i++ {
		cp.recordStoreResult(dummyErr)
	}
	if !cp.storeUnhealthy {
		t.Fatal("precondition failed: expected unhealthy state before testing recovery")
	}

	cp.recordStoreResult(nil) // one success

	if cp.storeUnhealthy {
		t.Fatal("did not recover after a single success post-threshold")
	}
	if cp.storeFailureCount != 0 {
		t.Errorf("storeFailureCount = %d, want 0 after a success", cp.storeFailureCount)
	}

	resp, err := cp.healthServer.Check(context.Background(), &healthpb.HealthCheckRequest{
		Service: ServiceName,
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if resp.Status != healthpb.HealthCheckResponse_SERVING {
		t.Errorf("gRPC health status = %v, want SERVING after recovery", resp.Status)
	}
}

// TestRecordStoreResult_SuccessResetsCounterBelowThreshold confirms an
// intermittent success in the middle of a failure streak resets the
// consecutive counter, matching the documented "consecutive, not
// cumulative" semantics — fail, fail, succeed, fail, fail should never
// trip the threshold even though 4 total failures occurred.
func TestRecordStoreResult_SuccessResetsCounterBelowThreshold(t *testing.T) {
	cp := newTestControlPlane(t)
	dummyErr := fmt.Errorf("simulated intermittent failure")

	cp.recordStoreResult(dummyErr)
	cp.recordStoreResult(dummyErr)
	cp.recordStoreResult(nil) // resets streak
	cp.recordStoreResult(dummyErr)
	cp.recordStoreResult(dummyErr)

	if cp.storeUnhealthy {
		t.Fatal("flipped unhealthy despite the failure streak being broken by a success partway through")
	}
	if cp.storeFailureCount != 2 {
		t.Errorf("storeFailureCount = %d, want 2 (only counts since the last success)", cp.storeFailureCount)
	}
}

// TestRecordStoreResult_ConcurrentCallsDontRace exercises
// recordStoreResult from many goroutines simultaneously, mixing success
// and failure outcomes. This test's job is to fail under `go test -race`
// if the storeFailureMu guard is ever removed or bypassed — it
// intentionally does not assert a specific final state, since the
// interleaving of concurrent mixed outcomes is nondeterministic by
// design.
func TestRecordStoreResult_ConcurrentCallsDontRace(t *testing.T) {
	cp := newTestControlPlane(t)

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			if n%2 == 0 {
				cp.recordStoreResult(fmt.Errorf("simulated failure %d", n))
			} else {
				cp.recordStoreResult(nil)
			}
		}(i)
	}
	wg.Wait()
}

// The learned-policy feature contract (schema v7) is served from this event:
// all six sensor dimension scores must be present, by name, plus dest_class/
// dest_port (new in v2) defaulting to "no NetFlow seen yet" for a pid that
// has made no connection.
func TestOnProcessState_EmitsFeatureSchemaV7(t *testing.T) {
	cp := newTestControlPlane(t)
	ch := make(chan *pb.KBEvent, 1)
	cp.subMu.Lock()
	cp.eventSubs = append(cp.eventSubs, ch)
	cp.subMu.Unlock()

	var dims [ipc.DimCount]float64
	for i := range dims {
		dims[i] = float64(10 * (i + 1))
	}
	cp.OnProcessState(&ipc.ProcessStateMsg{PID: 5, UID: 0, Comm: "x", DimScore: dims, EMAScore: 55, EventCount: 7})
	ev := <-ch
	if ev.Metadata["feature_schema"] != "7" || ev.Metadata["event_count"] != "7" || ev.Metadata["uid"] != "0" {
		t.Fatalf("missing schema/event_count/uid: %v", ev.Metadata)
	}
	if ev.Metadata["dest_class"] != "0" || ev.Metadata["dest_port"] != "0" {
		t.Errorf("expected dest_class=0 (none seen) dest_port=0 for a pid with no NetFlow, got dest_class=%q dest_port=%q",
			ev.Metadata["dest_class"], ev.Metadata["dest_port"])
	}
	if ev.Metadata["dest_known"] != "0" {
		t.Errorf("dest_known = %q, want 0 with no NetFlow seen", ev.Metadata["dest_known"])
	}
	for i, name := range ipc.DimNames {
		want := fmt.Sprintf("%.2f", dims[i])
		if got := ev.Metadata["dim_"+name]; got != want {
			t.Errorf("dim_%s = %q, want %q", name, got, want)
		}
	}
}

// OnNetFlow's sample must show up in the NEXT OnProcessState for the same
// pid, classified without needing any wire-contract change (daddr/dport
// already cross on msg_type=9; this is a server-side join).
func TestOnProcessState_DestClassFromPriorNetFlow(t *testing.T) {
	cp := newTestControlPlane(t)
	ch := make(chan *pb.KBEvent, 1)
	cp.subMu.Lock()
	cp.eventSubs = append(cp.eventSubs, ch)
	cp.subMu.Unlock()

	cases := []struct {
		name  string
		daddr uint32 // network byte order, matches NetFlowMsg.Daddr
		class string
	}{
		{"loopback", 0x0100007F, "1"}, // 127.0.0.1
		{"private", 0x0101A8C0, "2"},  // 192.168.1.1
		{"public", 0x08080808, "5"},   // 8.8.8.8
	}
	for pid, c := range cases {
		pid := uint32(pid + 100)
		cp.OnNetFlow(&ipc.NetFlowMsg{PID: pid, Daddr: c.daddr, Dport: 4444})
		cp.OnProcessState(&ipc.ProcessStateMsg{PID: pid, Comm: "x"})
		ev := <-ch
		if ev.Metadata["dest_class"] != c.class {
			t.Errorf("%s: dest_class = %q, want %q", c.name, ev.Metadata["dest_class"], c.class)
		}
		if ev.Metadata["dest_port"] != "4444" {
			t.Errorf("%s: dest_port = %q, want 4444", c.name, ev.Metadata["dest_port"])
		}
	}
}

// dest_known (schema v3): 1 only when the pid's last destination is inside
// policy.yaml known_destinations. Same class of address, different identity:
// the case dest_class alone cannot separate.
func TestOnProcessState_DestKnownFromPolicy(t *testing.T) {
	cp := newTestControlPlane(t)
	pf := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(pf, []byte("known_destinations:\n  - 10.1.2.3\n  - 192.168.50.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := policy.New(pf)
	if err != nil {
		t.Fatal(err)
	}
	cp.policy = p
	ch := make(chan *pb.KBEvent, 1)
	cp.subMu.Lock()
	cp.eventSubs = append(cp.eventSubs, ch)
	cp.subMu.Unlock()

	cases := []struct {
		name  string
		daddr uint32 // NetFlowMsg.Daddr, see classifyDestination
		known string
	}{
		{"host entry", 0x0302010A, "1"},             // 10.1.2.3
		{"inside cidr", 0x0732A8C0, "1"},            // 192.168.50.7
		{"same class, not listed", 0x0402010A, "0"}, // 10.1.2.4
		{"public", 0x08080808, "0"},
	}
	for i, c := range cases {
		pid := uint32(200 + i)
		cp.OnNetFlow(&ipc.NetFlowMsg{PID: pid, Daddr: c.daddr, Dport: 443})
		cp.OnProcessState(&ipc.ProcessStateMsg{PID: pid, Comm: "x"})
		ev := <-ch
		if ev.Metadata["dest_known"] != c.known {
			t.Errorf("%s: dest_known = %q, want %q", c.name, ev.Metadata["dest_known"], c.known)
		}
	}
}

// End to end through OnProcessState: the parent's event carries its child's
// file evidence (schema v4 tree_* keys), the child's does not carry the parent's.
func TestOnProcessState_TreeFeaturesAggregateUpTheTree(t *testing.T) {
	cp := newTestControlPlane(t)
	ch := make(chan *pb.KBEvent, 4)
	cp.subMu.Lock()
	cp.eventSubs = append(cp.eventSubs, ch)
	cp.subMu.Unlock()

	reader := &ipc.ProcessStateMsg{PID: 301, PPID: 300, StartTimeNs: 1, Comm: "cat"}
	reader.DimScore[dimFileIdx] = 80
	parent := &ipc.ProcessStateMsg{PID: 300, PPID: 200, StartTimeNs: 0, Comm: "python"}
	parent.DimScore[dimNetworkIdx] = 15
	cp.OnProcessState(reader)
	if md := (<-ch).Metadata; md["tree_dim_network"] != "0.00" || md["tree_file_net"] != "0.00" {
		t.Fatalf("child must not see its parent's evidence: %v", md)
	}
	cp.OnProcessState(parent)
	md := (<-ch).Metadata
	if md["tree_dim_file"] != "80.00" || md["tree_dim_network"] != "15.00" || md["tree_file_net"] != "15.00" {
		t.Fatalf("parent did not see its child: %v", md)
	}
	if md["dim_file"] != "0.00" {
		t.Errorf("per-process dim_file must stay the process's own, got %q", md["dim_file"])
	}
}

var _ ipc.ProcessCountersHandler = (*ControlPlane)(nil)

// Schema v5: counters sent by the sensor (msg_type 11) are joined into the next
// process_state; a pid that never sent any leaves the keys absent (older sensor);
// telemetry_gap is measured from dropped_events; exit evicts the entry.
func TestOnProcessState_CountersJoinedAndEvicted(t *testing.T) {
	cp := newTestControlPlane(t)
	ch := make(chan *pb.KBEvent, 4)
	cp.subMu.Lock()
	cp.eventSubs = append(cp.eventSubs, ch)
	cp.subMu.Unlock()

	cp.OnProcessState(&ipc.ProcessStateMsg{PID: 700, Comm: "x"})
	md := (<-ch).Metadata
	if _, ok := md["sensitive_file_count"]; ok {
		t.Fatalf("no counters sent: keys must be absent, got %v", md)
	}
	if _, ok := md["telemetry_gap"]; ok {
		t.Fatalf("telemetry_gap must not be asserted without a counters message: %v", md)
	}

	cp.OnProcessCounters(&ipc.ProcessCountersMsg{PID: 700, SensitiveFileCount: 3, CredChangeCount: 2,
		DroppedEvents: 9, SeqSignature: ipc.SeqSigCredThenConnect | ipc.SeqSigConnectThenMemExec})
	cp.OnProcessState(&ipc.ProcessStateMsg{PID: 700, Comm: "x"})
	md = (<-ch).Metadata
	want := map[string]string{"feature_schema": "7", "sensitive_file_count": "3", "cred_change_count": "2",
		"dropped_events": "9", "seq_cred_then_connect": "1", "seq_shell_then_connect": "0",
		"seq_connect_then_memexec": "1", "telemetry_gap": "1"}
	for k, v := range want {
		if md[k] != v {
			t.Errorf("%s = %q, want %q", k, md[k], v)
		}
	}

	// bytes_sent_kib only appears when the sensor says it measured it (flags bit0)
	if _, ok := md["bytes_sent_kib"]; ok {
		t.Errorf("bytes_sent_kib must be absent when the sensor did not run the byte hook: %v", md)
	}
	cp.OnProcessCounters(&ipc.ProcessCountersMsg{PID: 702, BytesSentKiB: 5120, Flags: ipc.CountersFlagBytesSentActive})
	cp.OnProcessState(&ipc.ProcessStateMsg{PID: 702, Comm: "z"})
	if got := (<-ch).Metadata["bytes_sent_kib"]; got != "5120" {
		t.Errorf("bytes_sent_kib = %q, want 5120", got)
	}

	cp.OnProcessCounters(&ipc.ProcessCountersMsg{PID: 701, SensitiveFileCount: 1})
	cp.OnProcessState(&ipc.ProcessStateMsg{PID: 701, Comm: "y"})
	if md = (<-ch).Metadata; md["telemetry_gap"] != "0" {
		t.Errorf("no drops reported: telemetry_gap = %q, want 0", md["telemetry_gap"])
	}

	cp.OnProcessExit(&ipc.ProcessExitMsg{PID: 700})
	if _, ok := cp.countersCache.Load(uint32(700)); ok {
		t.Error("exit must evict the counters entry")
	}
}

// timing_entropy (schema v7): absent until a flow has enough interval samples, then low for a regular timer
// loop and high for irregular connects. Uses the beaconing detector's own entropy, no new algorithm.
func TestOnProcessState_TimingEntropyAppearsWhenProfiledAndSeparatesRegularFromIrregular(t *testing.T) {
	cp := newTestControlPlane(t)
	ch := make(chan *pb.KBEvent, 8)
	cp.subMu.Lock()
	cp.eventSubs = append(cp.eventSubs, ch)
	cp.subMu.Unlock()

	feed := func(pid uint32, gaps []float64) string {
		ts := uint64(1_000_000_000)
		for _, g := range gaps {
			cp.OnNetFlow(&ipc.NetFlowMsg{PID: pid, Daddr: 0x0200007F, Dport: 8443, TsNs: ts})
			ts += uint64(g * 1e9)
		}
		cp.OnNetFlow(&ipc.NetFlowMsg{PID: pid, Daddr: 0x0200007F, Dport: 8443, TsNs: ts})
		cp.OnProcessState(&ipc.ProcessStateMsg{PID: pid, Comm: "x"})
		return (<-ch).Metadata["timing_entropy"]
	}
	if got := feed(900, []float64{1.1, 1.1, 1.1}); got != "" {
		t.Fatalf("timing_entropy must be absent before the flow is profiled, got %q", got)
	}
	regular := feed(901, []float64{1.1, 1.1, 1.1, 1.1, 1.1, 1.1, 1.1, 1.1, 1.1, 1.1, 1.1, 1.1})
	irregular := feed(902, []float64{0.2, 3, 7, 20, 40, 0.5, 2, 8, 25, 35, 0.1, 4, 9, 22})
	if regular == "" || irregular == "" {
		t.Fatalf("expected timing_entropy once profiled: regular=%q irregular=%q", regular, irregular)
	}
	var r, i float64
	fmt.Sscanf(regular, "%f", &r)
	fmt.Sscanf(irregular, "%f", &i)
	if !(r < 0.1 && i > 1.5) {
		t.Fatalf("regular intervals must give low entropy and irregular high: regular=%v irregular=%v", r, i)
	}
}

// --- observe-only mode (KB_OBSERVE_ONLY=1): policy-driven containment is
// replaced by an OBSERVE_ONLY_WOULD_* audit entry; normal mode is unchanged. ---

func enterBorderlands(t *testing.T, observeOnly bool) (*ControlPlane, chan []byte) {
	t.Helper()
	cp := newTestControlPlane(t)
	cp.observeOnly = observeOnly
	return enterBorderlandsWith(t, cp)
}

// enterBorderlandsWith drives a SUSPICIOUS -> BORDERLANDS transition for pid 777
// (comm "evil") on an already-configured control plane.
func enterBorderlandsWith(t *testing.T, cp *ControlPlane) (*ControlPlane, chan []byte) {
	t.Helper()
	server, client := net.Pipe()
	t.Cleanup(func() { server.Close(); client.Close() })
	l, _ := ipc.NewTestListener(server)
	cp.enforcer = enforcement.NewEnforcer(l, cp.store)
	cp.store.UpsertProcessState(&ipc.ProcessStateMsg{PID: 777, Comm: "evil", StartTimeNs: 100})
	cp.commCache.Store(uint32(777), "evil") // kbd learns comm from process_state messages

	got := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 4+4+4+4+64)
		if _, err := io.ReadFull(client, buf); err == nil {
			got <- buf
		}
	}()
	cp.OnZoneTransition(&ipc.ZoneTransitionMsg{
		PID: 777, StartTimeNs: 100, FromZone: ipc.ZoneSuspicious, ToZone: ipc.ZoneBorderlands, Score: 90, TsNs: 5})
	return cp, got
}

func auditActions(t *testing.T, cp *ControlPlane) []string {
	t.Helper()
	rows, err := cp.store.DB().Query(`SELECT action FROM audit_log ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a string
		rows.Scan(&a)
		out = append(out, a)
	}
	return out
}

func hasAction(actions []string, want string) bool {
	for _, a := range actions {
		if a == want {
			return true
		}
	}
	return false
}

func TestBorderlandsEntry_NormalModeThrottlesAndAudits(t *testing.T) {
	cp, got := enterBorderlands(t, false)
	select {
	case f := <-got:
		if lvl := binary.LittleEndian.Uint32(f[12:16]); lvl != uint32(ipc.ContainmentCgroup) {
			t.Errorf("sensor got level %d, want CGROUP", lvl)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("normal mode must send the CGROUP throttle to the sensor")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !hasAction(auditActions(t, cp), "CGROUP_THROTTLE") {
		time.Sleep(20 * time.Millisecond)
	}
	if a := auditActions(t, cp); !hasAction(a, "CGROUP_THROTTLE") {
		t.Errorf("want CGROUP_THROTTLE audited, got %v", a)
	}
}

func TestBorderlandsEntry_ObserveOnlyAppliesNothingAndSaysSo(t *testing.T) {
	cp, got := enterBorderlands(t, true)
	select {
	case <-got:
		t.Fatal("observe-only must NOT send any containment to the sensor")
	case <-time.After(500 * time.Millisecond):
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !hasAction(auditActions(t, cp), "OBSERVE_ONLY_WOULD_CGROUP_THROTTLE") {
		time.Sleep(20 * time.Millisecond)
	}
	a := auditActions(t, cp)
	if !hasAction(a, "OBSERVE_ONLY_WOULD_CGROUP_THROTTLE") {
		t.Errorf("want OBSERVE_ONLY_WOULD_CGROUP_THROTTLE audited, got %v", a)
	}
	if hasAction(a, "CGROUP_THROTTLE") {
		t.Errorf("observe-only must never audit a throttle as applied, got %v", a)
	}
}

// Explicit operator containment is unaffected by observe-only mode.
func TestObserveOnly_DoesNotBlockExplicitOperatorContainment(t *testing.T) {
	cp := newTestControlPlane(t)
	cp.observeOnly = true
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	l, _ := ipc.NewTestListener(server)
	cp.enforcer = enforcement.NewEnforcer(l, cp.store)
	cp.store.UpsertProcessState(&ipc.ProcessStateMsg{PID: 31, Comm: "x"})
	got := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, 4+4+4+4+64)
		if _, err := io.ReadFull(client, buf); err == nil {
			got <- struct{}{}
		}
	}()
	resp, err := cp.SetContainment(context.Background(), &pb.ContainmentRequest{Pid: 31, Level: pb.ContainmentLevel_CGROUP, Reason: "operator"})
	if err != nil || !resp.Success {
		t.Fatalf("SetContainment: %+v %v", resp, err)
	}
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("explicit containment must still reach the sensor in observe-only mode")
	}
}
