package controlplane

import (
	"log"

	"github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/internal/policy"
)

// SetJITPolicy loads jitpolicy.yaml and arms the control listener to push the declared JIT runtimes to every sensor
// that connects from now on (docs/development/jit-scoping-design.md). A missing file leaves the feature off and sends
// nothing; a malformed one is returned as an error so kbd refuses to start on a policy it could not apply, instead of
// silently running without it. Restart/reconnect-only, like the sensitive-paths push.
func (cp *ControlPlane) SetJITPolicy(path string) error {
	jp, err := policy.LoadJITPolicy(path)
	if err != nil {
		return err
	}
	if cp.controlListener != nil {
		cp.controlListener.SetJITRuntimes(jp.Runtimes, jp.Present)
	}
	switch {
	case !jp.Present:
		log.Printf("[KB] JIT scoping: off (no jitpolicy.yaml at %q)", path)
	case len(jp.Runtimes) == 0:
		log.Printf("[KB] JIT scoping: %s declares no runtimes; an empty registry is pushed (scoping off)", path)
	default:
		log.Printf("[KB] JIT scoping: %d declared runtime(s) from %s: anonymous-exec/RWX mappings of these executables no longer escalate on their own. "+
			"Requires a kbd_sensor build with the JIT registry reader and the exact-frame discard; an older sensor never reads msg_type 12 and its containment handler may mis-drain it", len(jp.Runtimes), path)
	}
	return nil
}
