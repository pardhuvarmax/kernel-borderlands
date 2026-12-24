package controlplane

import (
	"strings"
	"testing"
	"time"

	"github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/internal/ipc"
	pb "github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/proto"
)

// Tests for exfil_chain.beacon_needs_context (docs/development/beacon-context-gate-design.md): process context
// gates AUTOMATIC containment on a beacon alert, never the alert itself.

func TestFileEvidence_ReadOnlySubtreeQuery(t *testing.T) {
	c := newTreeCache()
	c.Update(st(201, 200, 2, 70, 0)) // reader
	c.Update(st(200, 100, 1, 0, 0))
	c.Update(st(100, 1000, 0, 0, 0))
	if ok, dim := c.FileEvidence(100, 60); !ok || dim != 70 {
		t.Fatalf("descendant evidence must reach the ancestor: ok=%v dim=%v", ok, dim)
	}
	if ok, _ := c.FileEvidence(100, 80); ok {
		t.Fatal("evidence below the threshold must not count")
	}
	if ok, _ := c.FileEvidence(100, 0); ok {
		t.Fatal("fileMin <= 0 means not configured and must report false")
	}
	if ok, _ := c.FileEvidence(200, 60); !ok {
		t.Fatal("a mid-tree node sees its own subtree")
	}
	if ok, _ := c.FileEvidence(201, 60); !ok || func() bool { _, d := c.FileEvidence(300, 60); return d != 0 }() {
		t.Fatal("reader sees itself; an unknown pid sees nothing")
	}
	// read-only: asking must not have marked anything alerted
	c.SetFileMin(60)
	c.NoteUnvouchedDest(100)
	if fire, _ := c.CheckChain(100); !fire {
		t.Fatal("FileEvidence must not consume the one-alert-per-incident state")
	}
}

func TestFileEvidence_ExitedReaderCountsBriefly(t *testing.T) {
	c := newTreeCache()
	c.Update(st(101, 100, 2, 70, 0))
	c.Exit(101)
	c.Update(st(100, 1000, 0, 0, 0))
	if ok, _ := c.FileEvidence(100, 60); !ok {
		t.Fatal("a short-lived reader within treeExitedTTL still counts")
	}
}

// driveBeacon builds the same tree as driveChain (tar 201 reads secrets under python3 100) when withSecrets is
// true, and then sends the rigid-then-frequent connect pattern that trips the beaconing detector from pid 100.
func driveBeacon(cp *ControlPlane, daddr uint32, withSecrets bool) {
	if withSecrets {
		m := st(201, 100, 2, 70, 0)
		m.Comm = "tar"
		cp.OnProcessState(m)
	}
	py := st(100, 1, 1, 0, 0)
	py.Comm = "python3"
	cp.OnProcessState(py)
	var ts uint64 = 1000
	const ns = 1e9
	for i := 0; i < 20; i++ {
		ts += 30 * ns
		cp.OnNetFlow(&ipc.NetFlowMsg{PID: 100, Daddr: daddr, Dport: 443, TsNs: ts})
	}
	for i := 0; i < 10; i++ {
		for j := 0; j < 40; j++ {
			ts += 1 * ns
			cp.OnNetFlow(&ipc.NetFlowMsg{PID: 100, Daddr: daddr, Dport: 443, TsNs: ts})
		}
	}
}

func beaconAlert(t *testing.T, sub chan *pb.Alert) *pb.Alert {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case a := <-sub:
			if a.AlertType == "EXFIL_BEACON_SUSPECTED" {
				return a
			}
		case <-deadline:
			t.Fatal("no EXFIL_BEACON_SUSPECTED alert")
		}
	}
}

func waitAction(t *testing.T, cp *ControlPlane, want string) bool {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hasAction(auditActions(t, cp), want) {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func hasEvidence(a *pb.Alert, prefix string) bool {
	for _, e := range a.Evidence {
		if strings.HasPrefix(e, prefix) {
			return true
		}
	}
	return false
}

const beaconOptIn = "policies:\n  - comm: python3\n    auto_namespace_on_exfil_beacon: true\n"

func newBeaconCP(t *testing.T, yaml string) *ControlPlane {
	cp := newTestControlPlane(t)
	cp.observeOnly = true // record the would-be containment instead of calling the enforcer
	withPolicy(t, cp, yaml)
	return cp
}

func TestBeaconContext_DefaultOffBehaviourUnchanged(t *testing.T) {
	cp := newBeaconCP(t, beaconOptIn)
	sub := subscribeAlerts(cp)
	driveBeacon(cp, daddrPublic, false) // no secrets in the tree
	a := beaconAlert(t, sub)
	if hasEvidence(a, "tree_file_evidence") || hasEvidence(a, "dest_unvouched") {
		t.Fatalf("with the gate off the alert must not change: %v", a.Evidence)
	}
	if !waitAction(t, cp, "OBSERVE_ONLY_WOULD_NAMESPACE_CONTAIN") {
		t.Fatalf("opted-in comm must still be contained as before, got %v", auditActions(t, cp))
	}
	if hasAction(auditActions(t, cp), "EXFIL_BEACON_CONTAIN_WITHHELD") {
		t.Fatal("nothing may be withheld when the gate is off")
	}
}

func TestBeaconContext_WithholdsWithoutSecretEvidence(t *testing.T) {
	cp := newBeaconCP(t, "exfil_chain:\n  beacon_needs_context: true\n"+beaconOptIn)
	sub := subscribeAlerts(cp)
	driveBeacon(cp, daddrPublic, false)
	a := beaconAlert(t, sub)
	if !hasEvidence(a, "tree_file_evidence=false") || !hasEvidence(a, "dest_unvouched=true") {
		t.Fatalf("alert must carry the context, got %v", a.Evidence)
	}
	if !waitAction(t, cp, "EXFIL_BEACON_CONTAIN_WITHHELD") {
		t.Fatalf("withheld containment must be audited, got %v", auditActions(t, cp))
	}
	if hasAction(auditActions(t, cp), "OBSERVE_ONLY_WOULD_NAMESPACE_CONTAIN") {
		t.Fatal("a beacon with no secret evidence must not be contained under the gate")
	}
}

func TestBeaconContext_ContainsWithSecretsAndUnvouchedDest(t *testing.T) {
	cp := newBeaconCP(t, "exfil_chain:\n  beacon_needs_context: true\n"+beaconOptIn)
	sub := subscribeAlerts(cp)
	driveBeacon(cp, daddrPublic, true)
	a := beaconAlert(t, sub)
	if !hasEvidence(a, "tree_file_evidence=true") || !hasEvidence(a, "dest_unvouched=true") {
		t.Fatalf("got %v", a.Evidence)
	}
	if !waitAction(t, cp, "OBSERVE_ONLY_WOULD_NAMESPACE_CONTAIN") {
		t.Fatalf("secrets plus unvouched destination must be contained, got %v", auditActions(t, cp))
	}
	if hasAction(auditActions(t, cp), "EXFIL_BEACON_CONTAIN_WITHHELD") {
		t.Fatal("nothing withheld when the context holds")
	}
}

func TestBeaconContext_WithholdsForVouchedDestination(t *testing.T) {
	cp := newBeaconCP(t, "known_destinations:\n  - 8.8.8.8\nexfil_chain:\n  beacon_needs_context: true\n"+beaconOptIn)
	sub := subscribeAlerts(cp)
	driveBeacon(cp, daddrPublic, true)
	a := beaconAlert(t, sub)
	if !hasEvidence(a, "tree_file_evidence=true") || !hasEvidence(a, "dest_unvouched=false") {
		t.Fatalf("got %v", a.Evidence)
	}
	if !waitAction(t, cp, "EXFIL_BEACON_CONTAIN_WITHHELD") {
		t.Fatalf("a vouched destination must withhold, got %v", auditActions(t, cp))
	}
}

func TestBeaconContext_LoopbackNeedsIncludeLoopback(t *testing.T) {
	// the lab's destinations are loopback: without include_loopback the destination is not "unvouched"
	cp := newBeaconCP(t, "exfil_chain:\n  beacon_needs_context: true\n"+beaconOptIn)
	sub := subscribeAlerts(cp)
	driveBeacon(cp, daddrLoopback2, true)
	a := beaconAlert(t, sub)
	if !hasEvidence(a, "dest_unvouched=false") {
		t.Fatalf("loopback must not count as unvouched by default: %v", a.Evidence)
	}

	cp2 := newBeaconCP(t, "exfil_chain:\n  beacon_needs_context: true\n  include_loopback: true\n"+beaconOptIn)
	sub2 := subscribeAlerts(cp2)
	driveBeacon(cp2, daddrLoopback2, true)
	if a := beaconAlert(t, sub2); !hasEvidence(a, "dest_unvouched=true") {
		t.Fatalf("with include_loopback the lab destination counts: %v", a.Evidence)
	}
}

func TestBeaconContext_NoOptInMeansNoContainmentEitherWay(t *testing.T) {
	cp := newBeaconCP(t, "exfil_chain:\n  beacon_needs_context: true\n")
	sub := subscribeAlerts(cp)
	driveBeacon(cp, daddrPublic, true)
	beaconAlert(t, sub)
	time.Sleep(150 * time.Millisecond)
	acts := auditActions(t, cp)
	if hasAction(acts, "OBSERVE_ONLY_WOULD_NAMESPACE_CONTAIN") || hasAction(acts, "EXFIL_BEACON_CONTAIN_WITHHELD") {
		t.Fatalf("the gate only narrows an opt-in; without one nothing is contained or withheld: %v", acts)
	}
}
