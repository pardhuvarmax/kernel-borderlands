package ipc

import "sync/atomic"

// Frame accounting for the telemetry socket. Reader.ReadLoop used to discard a frame with a wrong magic number or a
// payload that failed its length check without any trace, so a sensor and kbd that disagreed about a message could
// lose it invisibly. These counters make every such discard, and every frame received, visible; kbd logs them in a
// one-line summary (controlplane.ingestSummary). Package level because a Reader exists per connection.
var frameCounters struct {
	received        [16]atomic.Uint64 // frames per msg_type with a valid header
	parseFailed     [16]atomic.Uint64 // frames dropped because their payload failed parsing
	badMagic        atomic.Uint64
	unknownType     atomic.Uint64 // msg_type above the table (receiving anything unknown is not an error, it is counted)
	versionMismatch atomic.Uint64
}

// FrameStats is a snapshot of the reader's counters, indexed by wire msg_type.
type FrameStats struct {
	Received        [16]uint64
	ParseFailed     [16]uint64
	BadMagic        uint64
	UnknownType     uint64
	VersionMismatch uint64
}

// ReadFrameStats returns the counters accumulated since the process started.
func ReadFrameStats() FrameStats {
	var s FrameStats
	for i := range s.Received {
		s.Received[i] = frameCounters.received[i].Load()
		s.ParseFailed[i] = frameCounters.parseFailed[i].Load()
	}
	s.BadMagic = frameCounters.badMagic.Load()
	s.UnknownType = frameCounters.unknownType.Load()
	s.VersionMismatch = frameCounters.versionMismatch.Load()
	return s
}

func noteFrame(msgType uint8) {
	if int(msgType) < len(frameCounters.received) {
		frameCounters.received[msgType].Add(1)
	} else {
		frameCounters.unknownType.Add(1)
	}
}

func noteParseFailed(msgType uint8) {
	if int(msgType) < len(frameCounters.parseFailed) {
		frameCounters.parseFailed[msgType].Add(1)
	}
}
