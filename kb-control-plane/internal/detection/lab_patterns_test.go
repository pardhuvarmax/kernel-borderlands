package detection

import (
	"fmt"
	"testing"
)

// Characterisation of the detector on the timing patterns the attack lab produces (and on the regime the design doc
// targets). These do not assert that a beacon SHOULD be flagged; they pin what the detector does today so a change
// to it shows up as a diff. See docs/development/detection-evaluation-protocol.md section 8.

type pattern struct {
	name     string
	deltas   func(i int) float64 // seconds between successive connects
	n        int
	wantBeac bool
}

func runPattern(p pattern) (Result, bool) {
	d := NewDetector(DefaultEntropyThreshold)
	var ts uint64 = 1e9
	var last Result
	flagged := false
	for i := 0; i < p.n; i++ {
		ts += uint64(p.deltas(i) * nsPerSec)
		last = d.Observe(1, 0x7f000004, 8443, ts)
		if last.Beacon {
			flagged = true
		}
	}
	return last, flagged
}

func TestLabPatterns(t *testing.T) {
	jit := func(base, frac float64) func(int) float64 {
		return func(i int) float64 { return base * (1 + frac*float64((i*7919)%21-10)/10) }
	}
	cases := []pattern{
		// The lab's c2_beacon_real / benign_heartbeat_real: 20 check-ins, 0.8-1.2 s interval (fixed per run).
		{"lab beacon: 20 check-ins at 1.0 s (about 20 s)", func(int) float64 { return 1.0 }, 20, false},
		// Same steady beacon sustained for 10 minutes: does a steady beacon ever become a Beacon verdict?
		{"steady 1.0 s beacon, 600 check-ins (10 min)", func(int) float64 { return 1.0 }, 600, false},
		{"steady 10 s beacon, 120 check-ins (20 min)", func(int) float64 { return 10.0 }, 120, false},
		// Design-doc regime: low and slow, then the rate steps up (a persistent frequency shift).
		{"slow 10 s x 40 then 2 s x 200 (rate shift)", func(i int) float64 {
			if i < 40 {
				return 10
			}
			return 2
		}, 240, true},
		// Bursty, human-like traffic must not flag.
		{"bursty varied traffic", jit(5, 0.9), 200, false},
	}
	for _, c := range cases {
		r, flagged := runPattern(c)
		t.Logf("%-52s samples=%3d entropy=%.2f cusum=%v ever-beacon=%v", c.name, r.SampleCount, r.Entropy, r.CUSUMExceeded, flagged)
		if flagged != c.wantBeac {
			t.Errorf("%s: ever-beacon=%v, pinned %v", c.name, flagged, c.wantBeac)
		}
	}
	_ = fmt.Sprint
}
