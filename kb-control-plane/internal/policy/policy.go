package policy

import (
	"fmt"
	"log"
	"net"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// sensitivePathFloor mirrors the compiled-in default list in
// kb-core/userspace/sensor/kbd_sensor.c's populate_sensitive_paths() —
// keep these two in sync. sensitive_paths in policy.yaml is additive on
// top of this floor and can never remove or replace it.
var sensitivePathFloor = []string{"/etc/shadow", "/etc/sudoers", "/root/.ssh/"}

// sensitivePathMaxKeyLen matches the fixed-size BPF map key
// (char[64] in kb-core/ebpf/kbd_sensor.bpf.c) minus one byte for the
// NUL terminator.
const sensitivePathMaxKeyLen = 63

// sensitivePathMapCapacity matches kb_sensitive_paths' max_entries in
// kb-core/ebpf/kbd_sensor.bpf.c. Operator-supplied entries share this
// capacity with the compiled-in floor.
const sensitivePathMapCapacity = 64

type ProcessPolicy struct {
	Comm              string  `yaml:"comm"`
	SuspiciousThresh  float64 `yaml:"suspicious"`
	BorderlandsThresh float64 `yaml:"borderlands"`
	AllowNetwork      bool    `yaml:"allow_network"`
	AutoTerminate     bool    `yaml:"auto_terminate"`
	// AutoNamespaceOnExfilBeacon opts a comm into automatic NAMESPACE
	// containment when internal/detection's beaconing detector (docs/
	// development/control-aads/dev-exfiltration-detection.md) flags it —
	// off by default, mirroring AutoTerminate's opt-in posture. A
	// statistical timing/frequency heuristic has real false-positive
	// risk (see internal/detection/exfil.go's fidelity-limitation
	// comment), so auto-enforcement stays behind an explicit per-comm
	// choice rather than a global default-on behavior.
	AutoNamespaceOnExfilBeacon bool `yaml:"auto_namespace_on_exfil_beacon"`
	// AutoNamespaceOnExfilChain opts a comm into automatic NAMESPACE containment when the tree-level
	// exfiltration-chain detection (docs/development/exfil-chain-detection-design.md) flags a process tree
	// rooted at it. Off by default, same opt-in posture as AutoTerminate; it has no effect unless the
	// top-level exfil_chain.enabled is also true.
	AutoNamespaceOnExfilChain bool `yaml:"auto_namespace_on_exfil_chain"`
}

// ExfilChainConfig configures the tree-level exfiltration-chain alert (secret-file evidence plus a connection to
// an unvouched destination inside one process tree). Everything defaults to off/conservative: the detection is
// disabled unless the operator turns it on, because file-plus-network evidence is also produced by ordinary work
// (ssh and git read ~/.ssh and connect out; backups read /etc and upload).
type ExfilChainConfig struct {
	Enabled bool `yaml:"enabled"`
	// FileMin is the tree file-dimension score that counts as secret-file evidence (default 60; the credential
	// reads of the attack-lab corpora score 70).
	FileMin float64 `yaml:"file_min"`
	// IncludeLoopback makes loopback destinations count as unvouched. Off by default: a connection to
	// 127.0.0.0/8 never leaves the host. The attack lab turns it on because every lab destination is loopback.
	IncludeLoopback bool `yaml:"include_loopback"`
	// BeaconNeedsContext makes automatic NAMESPACE containment on a beacon alert (a comm's
	// auto_namespace_on_exfil_beacon) conditional on process context: the beacon's process tree must also show
	// secret-file evidence (file_min) and the beacon's destination must be unvouched. The alert itself is raised
	// either way, and carries the context in its evidence. Off by default, and independent of enabled: it uses
	// file_min and include_loopback but not the chain alert. Design: docs/development/beacon-context-gate-design.md.
	BeaconNeedsContext bool `yaml:"beacon_needs_context"`
}

// DefaultExfilChainFileMin is the file-dimension score treated as secret-file evidence when file_min is unset.
const DefaultExfilChainFileMin = 60.0

type PolicyFile struct {
	Defaults struct {
		Suspicious  float64 `yaml:"suspicious"`
		Borderlands float64 `yaml:"borderlands"`
	} `yaml:"defaults"`
	Policies       []ProcessPolicy `yaml:"policies"`
	SensitivePaths []string        `yaml:"sensitive_paths"`
	// KnownDestinations: IPv4 addresses or CIDRs the operator vouches for
	// (offsite backup host, internal API). Feeds the dest_known feature
	// (schema v3); never suppresses containment by itself.
	KnownDestinations []string `yaml:"known_destinations"`
	// ExfilChain: tree-level exfiltration-chain alert; see ExfilChainConfig. Disabled by default.
	ExfilChain ExfilChainConfig `yaml:"exfil_chain"`
}

// Engine only exposes what controlplane.go actually calls today
// (AutoTerminate). SuspiciousThreshold/BorderlandsThreshold were removed —
// zone classification now happens on the C side (kb_scoring.c) and arrives
// pre-computed in ProcessStateMsg.Zone; nothing on the Go side reads these
// per-comm thresholds anymore. defSus/defBor are parsed and kept only so
// loading a policy.yaml with defaults/thresholds in it doesn't silently
// ignore fields operators may still expect to configure — reintroduce the
// accessor methods if/when something on the Go side needs them again.
type Engine struct {
	byComm         map[string]ProcessPolicy
	defSus         float64
	defBor         float64
	sensitivePaths []string
	knownDests     []*net.IPNet
	exfilChain     ExfilChainConfig
}

func New(path string) (*Engine, error) {
	e := &Engine{byComm: make(map[string]ProcessPolicy), defSus: 40, defBor: 75,
		exfilChain: ExfilChainConfig{FileMin: DefaultExfilChainFileMin}}
	if path == "" {
		return e, nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		log.Printf("[Policy] no file at %s — defaults", path)
		return e, nil
	}

	var pf PolicyFile
	if err := yaml.Unmarshal(data, &pf); err != nil {
		return nil, err
	}
	if pf.Defaults.Suspicious > 0 {
		e.defSus = pf.Defaults.Suspicious
	}
	if pf.Defaults.Borderlands > 0 {
		e.defBor = pf.Defaults.Borderlands
	}
	for _, p := range pf.Policies {
		e.byComm[p.Comm] = p
	}
	e.exfilChain = pf.ExfilChain
	if e.exfilChain.FileMin <= 0 {
		e.exfilChain.FileMin = DefaultExfilChainFileMin
	}
	if e.exfilChain.Enabled {
		log.Printf("[Policy] exfil_chain detection ENABLED (file_min=%.0f include_loopback=%v)", e.exfilChain.FileMin, e.exfilChain.IncludeLoopback)
	}
	log.Printf("[Policy] loaded %d process policies", len(pf.Policies))

	sp, err := validateSensitivePaths(pf.SensitivePaths)
	if err != nil {
		log.Printf("[Policy] sensitive_paths rejected, falling back to compiled-in floor only: %v", err)
	} else {
		e.sensitivePaths = sp
		if len(sp) > 0 {
			log.Printf("[Policy] loaded %d additional sensitive path(s)", len(sp))
		}
	}

	kd, err := parseKnownDestinations(pf.KnownDestinations)
	if err != nil {
		log.Printf("[Policy] known_destinations rejected, treating no destination as known: %v", err)
	} else {
		e.knownDests = kd
		if len(kd) > 0 {
			log.Printf("[Policy] loaded %d known destination(s)", len(kd))
		}
	}
	return e, nil
}

// parseKnownDestinations rejects the whole list on any bad entry (same
// posture as validateSensitivePaths) so a typo can never half-apply. Only
// IPv4 is accepted because the sensor's NetFlow record is IPv4-only. A
// bare address means /32. 0.0.0.0/0 and other prefixes shorter than /8 are
// refused: they would mark every destination "known" and silently turn
// the feature off.
func parseKnownDestinations(entries []string) ([]*net.IPNet, error) {
	out := make([]*net.IPNet, 0, len(entries))
	for _, raw := range entries {
		t := strings.TrimSpace(raw)
		if t == "" {
			return nil, fmt.Errorf("empty known_destinations entry")
		}
		if !strings.Contains(t, "/") {
			t += "/32"
		}
		ip, n, err := net.ParseCIDR(t)
		if err != nil || ip.To4() == nil {
			return nil, fmt.Errorf("known_destinations entry %q is not an IPv4 address or CIDR", raw)
		}
		if ones, _ := n.Mask.Size(); ones < 8 {
			return nil, fmt.Errorf("known_destinations entry %q is broader than /8 and would match almost every destination", raw)
		}
		out = append(out, n)
	}
	return out, nil
}

// IsKnownDestination reports whether ip falls inside an operator-listed
// known destination. False for nil/IPv6 and when nothing is configured.
func (e *Engine) IsKnownDestination(ip net.IP) bool {
	if e == nil || ip.To4() == nil {
		return false
	}
	for _, n := range e.knownDests {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// DefaultSuspiciousThreshold and DefaultBorderlandsThreshold expose the
// parsed defaults.suspicious/defaults.borderlands values for read-only
// display (e.g. kb-dashboard's Settings page, GET /api/policy) — purely
// informational. Per this type's own comment above, these are NOT
// consulted anywhere in Go's own zone-classification logic (that moved to
// kb_scoring.c); do not add enforcement behavior against these values
// without first confirming nothing on the C side would double-apply it.
func (e *Engine) DefaultSuspiciousThreshold() float64  { return e.defSus }
func (e *Engine) DefaultBorderlandsThreshold() float64 { return e.defBor }

func (e *Engine) AutoTerminate(comm string) bool {
	if p, ok := e.byComm[comm]; ok {
		return p.AutoTerminate
	}
	return false
}

// ExfilChain returns the tree-level exfiltration-chain settings (disabled, file_min 60, loopback excluded by
// default). Safe on a nil Engine.
func (e *Engine) ExfilChain() ExfilChainConfig {
	if e == nil {
		return ExfilChainConfig{FileMin: DefaultExfilChainFileMin}
	}
	return e.exfilChain
}

// AutoNamespaceOnExfilChain reports whether comm opted into automatic NAMESPACE containment on an
// EXFIL_CHAIN_SUSPECTED alert (off unless listed in policies with auto_namespace_on_exfil_chain: true).
func (e *Engine) AutoNamespaceOnExfilChain(comm string) bool {
	if e == nil {
		return false
	}
	if p, ok := e.byComm[comm]; ok {
		return p.AutoNamespaceOnExfilChain
	}
	return false
}

func (e *Engine) AutoNamespaceOnExfilBeacon(comm string) bool {
	if p, ok := e.byComm[comm]; ok {
		return p.AutoNamespaceOnExfilBeacon
	}
	return false
}

// SensitivePaths returns the validated, deduplicated operator-supplied
// additions to the LSM file-block list — never including the compiled-in
// floor itself (that stays hardcoded in kbd_sensor.c and is merged in on
// the C side). Empty if policy.yaml had none, or if validation rejected
// the list — in either case the compiled-in floor still applies on its
// own.
func (e *Engine) SensitivePaths() []string {
	return e.sensitivePaths
}

// validateSensitivePaths rejects the whole list on any single bad entry
// (rather than silently dropping just the offender) so a typo in
// policy.yaml can never partially, confusingly apply. Returns a
// deduplicated list with the compiled-in floor excluded.
func validateSensitivePaths(paths []string) ([]string, error) {
	floor := make(map[string]bool, len(sensitivePathFloor))
	for _, p := range sensitivePathFloor {
		floor[p] = true
	}

	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if p == "" {
			return nil, fmt.Errorf("empty sensitive_paths entry")
		}
		if !strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("sensitive_paths entry %q must be an absolute path", p)
		}
		if p == "/" {
			return nil, fmt.Errorf("sensitive_paths entry \"/\" would block all file opens system-wide (LSM hook matches directory prefixes)")
		}
		if len(p) > sensitivePathMaxKeyLen {
			return nil, fmt.Errorf("sensitive_paths entry %q is %d bytes, exceeds the %d-byte fixed-size BPF map key", p, len(p), sensitivePathMaxKeyLen)
		}
		if floor[p] {
			continue // already protected by the compiled-in floor, silently skip
		}
		if seen[p] {
			continue // duplicate within the list, silently skip
		}
		seen[p] = true
		out = append(out, p)
	}

	if maxOperatorEntries := sensitivePathMapCapacity - len(sensitivePathFloor); len(out) > maxOperatorEntries {
		return nil, fmt.Errorf("sensitive_paths has %d entries after dedup, exceeds the %d slots available beyond the compiled-in floor (map capacity %d)", len(out), maxOperatorEntries, sensitivePathMapCapacity)
	}

	return out, nil
}
