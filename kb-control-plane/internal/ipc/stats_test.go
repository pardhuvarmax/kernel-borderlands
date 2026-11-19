package ipc

import (
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
)

type countingHandler struct{ transitions, states atomic.Int32 }

func (h *countingHandler) OnProcessState(*ProcessStateMsg)     { h.states.Add(1) }
func (h *countingHandler) OnZoneTransition(*ZoneTransitionMsg) { h.transitions.Add(1) }
func (h *countingHandler) OnProcessExit(*ProcessExitMsg)       {}
func (h *countingHandler) OnNetFlow(*NetFlowMsg)               {}

// frame builds a length-prefixed frame of `total` bytes (header included) with the given magic and msg_type.
func frame(magic uint16, msgType uint8, total int) []byte {
	b := make([]byte, 4+total)
	binary.LittleEndian.PutUint32(b, uint32(total))
	binary.LittleEndian.PutUint16(b[4:], magic)
	b[6] = WireVersion
	b[7] = msgType
	return b
}

// Frames the reader cannot use used to vanish without a trace. Each is now counted: received frames by type, a payload
// that fails its length check, and a wrong magic number.
func TestReadLoopCountsReceivedAndSilentlyDroppedFrames(t *testing.T) {
	before := ReadFrameStats()
	server, client := net.Pipe()
	h := &countingHandler{}
	done := make(chan error, 1)
	go func() { done <- NewReader(server, h).ReadLoop() }()

	client.Write(frame(WireMagic, WireMsgZoneTransition, 40)) // valid transition
	client.Write(frame(WireMagic, WireMsgZoneTransition, 12)) // too short: dropped, counted
	client.Write(frame(0x0000, WireMsgZoneTransition, 40))    // wrong magic: dropped, counted
	client.Write(frame(WireMagic, WireMsgProcessState, 128))  // valid state
	client.Close()
	if err := <-done; err != nil {
		t.Fatalf("ReadLoop: %v", err)
	}

	after := ReadFrameStats()
	if got := after.Received[WireMsgZoneTransition] - before.Received[WireMsgZoneTransition]; got != 2 {
		t.Errorf("transition frames received = %d, want 2 (one valid, one too short; the bad-magic frame is not a KB frame)", got)
	}
	if got := after.ParseFailed[WireMsgZoneTransition] - before.ParseFailed[WireMsgZoneTransition]; got != 1 {
		t.Errorf("transition parse failures = %d, want 1", got)
	}
	if got := after.BadMagic - before.BadMagic; got != 1 {
		t.Errorf("bad magic frames = %d, want 1", got)
	}
	if got := after.Received[WireMsgProcessState] - before.Received[WireMsgProcessState]; got != 1 {
		t.Errorf("state frames received = %d, want 1", got)
	}
	if h.transitions.Load() != 1 || h.states.Load() != 1 {
		t.Errorf("handler saw %d transitions and %d states, want 1 and 1", h.transitions.Load(), h.states.Load())
	}
}
