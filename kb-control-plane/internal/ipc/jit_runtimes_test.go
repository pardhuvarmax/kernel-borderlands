package ipc

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

// buildJITFrame builds the expected payload independently of SendJITRuntimes, byte by byte, from the layout in
// kb-core/include/kb_jit_registry.h: header (magic LE 0x4B42, version, msg_type 12) | uint32 count | 64-byte keys.
func buildJITFrame(paths ...string) []byte {
	b := []byte{0x42, 0x4B, WireVersion, 12}
	b = append(b, u32(uint32(len(paths)))...)
	for _, p := range paths {
		key := make([]byte, 64)
		copy(key, p)
		b = append(b, key...)
	}
	return b
}

func readOneFrame(t *testing.T, c net.Conn) []byte {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var length uint32
	if err := binary.Read(c, binary.LittleEndian, &length); err != nil {
		t.Fatalf("reading length prefix: %v", err)
	}
	buf := make([]byte, length)
	if _, err := readFull(c, buf); err != nil {
		t.Fatalf("reading frame: %v", err)
	}
	return buf
}

func TestSendJITRuntimes_WireFormat(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	paths := []string{"/usr/local/openjdk-8/bin/java", "/usr/bin/ruby"}
	go func() { _ = SendJITRuntimes(server, paths) }()

	got := readOneFrame(t, client)
	want := buildJITFrame(paths...)
	if !bytesEqual(got, want) {
		t.Fatalf("frame mismatch\ngot:  %x\nwant: %x", got, want)
	}
	if KBWireMsgJITRuntimes != 12 {
		t.Errorf("KBWireMsgJITRuntimes = %d, the sensor's KB_WIRE_MSG_JIT_RUNTIMES is 12", KBWireMsgJITRuntimes)
	}
}

func TestSendJITRuntimes_EmptyListIsAValidFrame(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go func() { _ = SendJITRuntimes(server, nil) }()
	got := readOneFrame(t, client)
	if !bytesEqual(got, buildJITFrame()) || len(got) != 8 {
		t.Fatalf("empty frame = %x (len %d), want header + count 0", got, len(got))
	}
}

func TestSendJITRuntimes_RejectsWhatDoesNotFitTheSensorRegistry(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	if err := SendJITRuntimes(server, []string{"/" + strings.Repeat("a", 70)}); err == nil {
		t.Error("a path longer than the 64-byte key must be rejected, not truncated")
	}
	many := make([]string, 65)
	for i := range many {
		many[i] = "/usr/bin/x"
	}
	if err := SendJITRuntimes(server, many); err == nil {
		t.Error("more than 64 runtimes must be rejected: the sensor rejects an over-bound frame, so sending it would silently disable scoping")
	}
}

func TestPushConnectTimeFrames_JITNotConfiguredSendsNothing(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	l := &Listener{conns: map[net.Conn]bool{}}
	// SetJITRuntimes never called: an older sensor must not receive a frame it cannot read.
	done := make(chan struct{})
	go func() { l.pushConnectTimeFrames(server); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("pushConnectTimeFrames blocked: it tried to write a frame nobody configured")
	}
}

func TestPushConnectTimeFrames_JITIsSentLastAfterRulesAndSensitivePaths(t *testing.T) {
	rulesPath := writeTempRulesYAML(t, testRulesYAML)
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	l := &Listener{conns: map[net.Conn]bool{}}
	l.SetRulesPath(rulesPath)
	l.SetSensitivePaths([]string{"/etc/shadow"})
	l.SetJITRuntimes([]string{"/usr/bin/ruby"}, true)
	go l.pushConnectTimeFrames(server)

	first, second, third := readOneFrame(t, client), readOneFrame(t, client), readOneFrame(t, client)
	if first[3] != 3 || second[3] != KBWireMsgSensitivePaths || third[3] != KBWireMsgJITRuntimes {
		t.Fatalf("msg_type order = %d, %d, %d; want rules (3), sensitive paths (%d), JIT (%d): the sensor's blind connect-time readers "+
			"consume the first two frames and would drop an out-of-place JIT frame", first[3], second[3], third[3], KBWireMsgSensitivePaths, KBWireMsgJITRuntimes)
	}
	if !bytesEqual(third, buildJITFrame("/usr/bin/ruby")) {
		t.Errorf("JIT frame bytes = %x", third)
	}
}

func TestPushConnectTimeFrames_JITEnabledWithNoRuntimesSendsAnEmptyFrame(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	l := &Listener{conns: map[net.Conn]bool{}}
	l.SetJITRuntimes(nil, true) // jitpolicy.yaml exists with `runtimes: []`: switches scoping off in a running sensor
	go l.pushConnectTimeFrames(server)
	got := readOneFrame(t, client)
	if got[3] != KBWireMsgJITRuntimes || len(got) != 8 {
		t.Fatalf("want an empty JIT frame, got %x", got)
	}
}
