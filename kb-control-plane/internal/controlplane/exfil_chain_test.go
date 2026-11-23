package controlplane

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/internal/ipc"
	"github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/internal/policy"
	pb "github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/proto"
)

// --- treeCache.CheckChain: the shape taken from the lab corpora (a python process runs `sudo tar` on the secrets
// as a descendant, then makes the connect itself). Descendant evidence feeds ancestors.

func chainTree() *treeCache {
	c := newTreeCache()
	c.SetFileMin(60)
	return c
}

func TestChain_FiresOnceWhenDescendantReadsAndAncestorConnects(t *testing.T) {
	c := chainTree()
	c.Update(st(201, 200, 2, 70, 0)) // tar: secret-file evidence
	c.Update(st(200, 100, 1, 0, 0))  // sudo
	c.Update(st(100, 1000, 0, 0, 0)) // python
	c.NoteUnvouchedDest(100)         // python connects to an unvouched host
	fire, ev := c.CheckChain(100)
	if !fire {
		t.Fatal("secrets in a descendant plus an unvouched connect in the ancestor must fire")
	}
	if ev.FileDim != 70 || ev.FileBeforeDest != "yes" || ev.TreeNodes != 3 {
		t.Fatalf("unexpected evidence: %+v", ev)
	}
	if again, _ := c.CheckChain(100); again {
		t.Fatal("must fire once per incident, not on every later check")
	}
}

func TestChain_AlertedDescendantAndAncestorCoverTheIncident(t *testing.T) {
	c := chainTree()
	c.Update(st(201, 200, 2, 70, 0))
	c.Update(st(200, 100, 1, 0, 0))
	c.Update(st(100, 1000, 0, 0, 0))
	c.NoteUnvouchedDest(200)
	if fire, _ := c.CheckChain(200); !fire {
		t.Fatal("the connecting process's tree should fire")
	}
	if fire, _ := c.CheckChain(100); fire {
		t.Fatal("an ancestor of an alerted node must not alert again for the same incident")
	}
	// a node whose subtree contains the alerted node is covered too
	c.Update(st(300, 1000, 5, 0, 0))
	if fire, _ := c.CheckChain(300); fire {
		t.Fatal("an unrelated sibling with no evidence must not fire")
	}
}

func TestChain_NeedsBothKindsOfEvidence(t *testing.T) {
	c := chainTree()
	c.Update(st(101, 100, 2, 70, 0))
	c.Update(st(100, 1000, 1, 0, 0))
	if fire, _ := c.CheckChain(100); fire {
		t.Fatal("secret-file evidence without a connection must not fire")
	}
	d := chainTree()
	d.Update(st(100, 1000, 1, 0, 0))
	d.NoteUnvouchedDest(100)
	if fire, _ := d.CheckChain(100); fire {
		t.Fatal("a connection without secret-file evidence must not fire")
	}
	e := chainTree()
	e.Update(st(100, 1000, 1, 30, 0)) // below file_min
	e.NoteUnvouchedDest(100)
	if fire, _ := e.CheckChain(100); fire {
		t.Fatal("file evidence below file_min must not fire")
	}
}

func TestChain_DisabledWithoutFileMin(t *testing.T) {
	c := newTreeCache() // fileMin never set: detection off
	c.Update(st(100, 1000, 1, 70, 0))
	c.NoteUnvouchedDest(100)
	if fire, _ := c.CheckChain(100); fire {
		t.Fatal("must not fire when file_min was never configured")
	}
}

func TestChain_FileEvidenceAfterConnectIsReportedNotRequired(t *testing.T) {
	c := chainTree()
	c.Update(st(100, 1000, 1, 0, 0))
	c.NoteUnvouchedDest(100)
	time.Sleep(2 * time.Millisecond)
	c.Update(st(101, 100, 2, 70, 0)) // the read is reported after the connect
	fire, ev := c.CheckChain(100)
	if !fire || ev.FileBeforeDest != "no" {
		t.Fatalf("arrival order is informational: fire=%v ev=%+v", fire, ev)
	}
}

func TestChain_ExitedReaderStillCountsBriefly(t *testing.T) {
	c := chainTree()
	c.Update(st(101, 100, 2, 70, 0))
	c.Update(st(101, 0, 2, 0, 0)) // exit snapshot
	c.Exit(101)
	c.Update(st(100, 1000, 1, 0, 0))
	c.NoteUnvouchedDest(100)
	if fire, _ := c.CheckChain(100); !fire {
		t.Fatal("a short-lived reader that already exited must still count (treeExitedTTL)")
	}
}

// --- ControlPlane integration. Daddr is the little-endian view of the network-order bytes (see classifyDestination).

const (
	daddrLoopback2 = 0x0200007F // 127.0.0.2
	daddrPublic    = 0x08080808 // 8.8.8.8
	daddrBackup    = 0x0302010A // 10.1.2.3
)

func withPolicy(t *testing.T, cp *ControlPlane, yaml string) {
	t.Helper()
	pf := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(pf, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := policy.New(pf)
	if err != nil {
		t.Fatal(err)
	}
	cp.policy = p
}

// the lab shape: tar (pid 201, child of python 100) reads the secrets; python then connects out
func driveChain(cp *ControlPlane, daddr uint32) {
	m := st(201, 100, 2, 70, 0)
	m.Comm = "tar"
	cp.OnProcessState(m)
	py := st(100, 1, 1, 0, 0)
	py.Comm = "python3"
	cp.OnProcessState(py)
	cp.OnNetFlow(&ipc.NetFlowMsg{PID: 100, Daddr: daddr, Dport: 8443, TsNs: 5})
}

func noAlert(t *testing.T, ch chan *pb.Alert) {
	t.Helper()
	select {
	case a := <-ch:
		t.Fatalf("expected no alert, got %s", a.AlertType)
	case <-time.After(150 * time.Millisecond):
	}
}

func TestExfilChain_DisabledByDefault(t *testing.T) {
	cp := newTestControlPlane(t)
	sub := subscribeAlerts(cp)
	driveChain(cp, daddrPublic)
	noAlert(t, sub)
}

func TestExfilChain_EnabledRaisesOneAlertAndAudits(t *testing.T) {
	cp := newTestControlPlane(t)
	withPolicy(t, cp, "exfil_chain:\n  enabled: true\n")
	sub := subscribeAlerts(cp)
	driveChain(cp, daddrPublic)
	a := waitForAlert(t, sub)
	if a.AlertType != "EXFIL_CHAIN_SUSPECTED" || a.Pid != 100 || a.Comm != "python3" {
		t.Fatalf("unexpected alert: %+v", a)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !hasAction(auditActions(t, cp), "EXFIL_CHAIN_SUSPECTED") {
		time.Sleep(10 * time.Millisecond)
	}
	acts := auditActions(t, cp)
	if !hasAction(acts, "EXFIL_CHAIN_SUSPECTED") {
		t.Fatalf("alert must be audited, got %v", acts)
	}
	// alert only: no zone change and no automatic containment without the per-comm opt-in
	if hasAction(acts, "NAMESPACE_CONTAIN") || hasAction(acts, "OBSERVE_ONLY_WOULD_NAMESPACE_CONTAIN") {
		t.Fatalf("no containment without auto_namespace_on_exfil_chain, got %v", acts)
	}
	// a repeat connect does not alert again
	cp.OnNetFlow(&ipc.NetFlowMsg{PID: 100, Daddr: daddrPublic, Dport: 8443, TsNs: 9})
	noAlert(t, sub)
}

func TestExfilChain_LoopbackExcludedUnlessIncluded(t *testing.T) {
	cp := newTestControlPlane(t)
	withPolicy(t, cp, "exfil_chain:\n  enabled: true\n")
	sub := subscribeAlerts(cp)
	driveChain(cp, daddrLoopback2)
	noAlert(t, sub)

	cp2 := newTestControlPlane(t)
	withPolicy(t, cp2, "exfil_chain:\n  enabled: true\n  include_loopback: true\n")
	sub2 := subscribeAlerts(cp2)
	driveChain(cp2, daddrLoopback2)
	if a := waitForAlert(t, sub2); a.AlertType != "EXFIL_CHAIN_SUSPECTED" {
		t.Fatalf("with include_loopback the lab shape must alert, got %s", a.AlertType)
	}
}

func TestExfilChain_KnownDestinationWithheldAlert(t *testing.T) {
	cp := newTestControlPlane(t)
	withPolicy(t, cp, "known_destinations:\n  - 10.1.2.3\nexfil_chain:\n  enabled: true\n")
	sub := subscribeAlerts(cp)
	driveChain(cp, daddrBackup)
	noAlert(t, sub)
}

func TestExfilChain_OptInContainmentHonoursObserveOnly(t *testing.T) {
	cp := newTestControlPlane(t)
	cp.observeOnly = true
	withPolicy(t, cp, "exfil_chain:\n  enabled: true\npolicies:\n  - comm: python3\n    auto_namespace_on_exfil_chain: true\n")
	sub := subscribeAlerts(cp)
	driveChain(cp, daddrPublic)
	waitForAlert(t, sub)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !hasAction(auditActions(t, cp), "OBSERVE_ONLY_WOULD_NAMESPACE_CONTAIN") {
		time.Sleep(10 * time.Millisecond)
	}
	if acts := auditActions(t, cp); !hasAction(acts, "OBSERVE_ONLY_WOULD_NAMESPACE_CONTAIN") {
		t.Fatalf("opted-in comm in observe-only mode must audit a would-contain entry, got %v", acts)
	}
}
