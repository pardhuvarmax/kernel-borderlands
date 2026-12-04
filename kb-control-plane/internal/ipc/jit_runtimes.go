package ipc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"net"
)

// KBWireMsgJITRuntimes is the kbd -> sensor registry of operator-declared JIT runtimes
// (docs/development/jit-scoping-design.md, KB_WIRE_MSG_JIT_RUNTIMES in kb-core/userspace/bridge/kb_bridge.h).
// 12 is the next value after msg_type 11 (process counters) and is unused on both sides.
const KBWireMsgJITRuntimes uint8 = 12

const (
	jitPathKeySize = 64 // kb-core/include/kb_jit_registry.h KB_JIT_PATH_KEY_SIZE
	jitMaxRuntimes = 64 // KB_JIT_MAX_RUNTIMES: the sensor rejects an over-bound frame outright
)

// SendJITRuntimes frames and transmits the JIT runtime registry to one sensor. The frame REPLACES the sensor's
// registry, so an empty list is a real, meaningful frame: it switches scoping off in a running sensor. Layout, the
// same shape as the sensitive-paths push:
//
//	[4-byte LE length][magic LE 0x4B42][version][msg_type=12][uint32 LE count][count * 64-byte NUL-padded path]
//
// Oversize input is rejected here and never truncated: the sensor rejects a frame over its bound, and a path that did
// not fit would otherwise be dropped silently, leaving a half-applied policy.
func SendJITRuntimes(conn net.Conn, paths []string) error {
	if len(paths) > jitMaxRuntimes {
		return fmt.Errorf("jit runtimes: %d entries, the sensor registry holds at most %d", len(paths), jitMaxRuntimes)
	}
	var buf bytes.Buffer
	binary.Write(&buf, binary.LittleEndian, WireMagic)
	binary.Write(&buf, binary.LittleEndian, WireVersion)
	binary.Write(&buf, binary.LittleEndian, KBWireMsgJITRuntimes)
	binary.Write(&buf, binary.LittleEndian, uint32(len(paths)))
	for _, p := range paths {
		if len(p) >= jitPathKeySize {
			return fmt.Errorf("jit runtimes: path %q does not fit the %d-byte wire key", p, jitPathKeySize)
		}
		var key [jitPathKeySize]byte
		copy(key[:], p)
		buf.Write(key[:])
	}

	payload := buf.Bytes()
	var prefix [4]byte
	binary.LittleEndian.PutUint32(prefix[:], uint32(len(payload)))
	if _, err := conn.Write(prefix[:]); err != nil {
		return fmt.Errorf("write prefix: %w", err)
	}
	if _, err := conn.Write(payload); err != nil {
		return fmt.Errorf("write payload: %w", err)
	}
	log.Printf("[IPC] Sent %d JIT runtime(s) to kbd_sensor", len(paths))
	return nil
}
