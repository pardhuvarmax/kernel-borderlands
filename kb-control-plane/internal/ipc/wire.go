package ipc

import (
    "encoding/binary"
    "fmt"
    "io"
    "math"
    "net"
    "os"
)

const (
    WireMagic          uint16 = 0x4B42
    WireVersion        uint8  = 3
    WireMsgProcessState   uint8 = 1
    WireMsgZoneTransition uint8 = 2
    WireMsgNetFlow        uint8 = 9
    DefaultSocketPath           = "/run/kb/kbd.sock"
    DimCount                    = 6
)
func GetSocketPath() string {
    if p := os.Getenv("KB_SOCKET_PATH"); p != ""{
        return p
    }
    return DefaultSocketPath
}

// GetControlSocketPath returns the path for the Go -> sensor control
// channel (SocketControl), mirroring GetSocketPath's env-override pattern.
func GetControlSocketPath() string {
    if p := os.Getenv("KB_CONTROL_SOCKET_PATH"); p != "" {
        return p
    }
    return SocketControl
}

type KBZone uint32
const (
    ZoneSafe        KBZone = 0
    ZoneSuspicious  KBZone = 1
    ZoneBorderlands KBZone = 2
)
func (z KBZone) String() string {
    switch z {
    case ZoneSafe:        return "SAFE"
    case ZoneSuspicious:  return "SUSPICIOUS"
    case ZoneBorderlands: return "BORDERLANDS"
    default:              return "UNKNOWN"
    }
}

var DimNames   = [DimCount]string{"process","syscall","privilege","file","network","memory"}
var DimWeights = [DimCount]float64{0.20,0.25,0.20,0.10,0.10,0.15}

type ProcessStateMsg struct {
    PID                     uint32
    PPID                    uint32
    UID                     uint32
    Comm                    string
    StartTimeNs             uint64
    LastUpdatedNs           uint64
    DimScore                [DimCount]float64
    CompositeScore          float64
    EMAScore                float64
    SyscallEntropyLifetime  float64  // advisory only — do NOT use for zone decisions
    Zone                    KBZone
    EventCount              uint32
}

type ZoneTransitionMsg struct {
    PID          uint32
    StartTimeNs  uint64  // PID-reuse guard — verify before enforcing
    FromZone     KBZone
    ToZone       KBZone
    Score        float64
    TsNs         uint64
}

// NetFlowMsg mirrors C's struct kb_wire_net_flow exactly (kb_bridge.h) —
// one per KB_EVT_NETWORK_CONNECT, sent from kbd_sensor.c's userspace
// event handler (not the eBPF program). Feeds internal/detection's
// beaconing/exfiltration timing-entropy detector.
type NetFlowMsg struct {
    PID   uint32
    Daddr uint32 // destination IPv4, network byte order (matches e->daddr)
    Dport uint16 // destination port, host byte order
    TsNs  uint64
}

// ContainmentAckHandler is an optional extension of MessageHandler: a handler
// that also implements it receives the sensor's reply to each containment
// command (msg_type 10). Kept separate so existing handlers and test fakes
// keep compiling, and so an older kbd-side handler simply ignores acks.
type ContainmentAckHandler interface {
    OnContainmentAck(msg *ContainmentAckMsg)
}

// ProcessCountersMsg mirrors C's struct kb_wire_process_counters exactly
// (kb_bridge.h, 48 bytes). BytesSentKiB counts bytes on IPv4/IPv6 sockets, but only when the
// sensor was started with KB_BYTES_SENT=1 (Flags bit0); otherwise 0 means "no data", not "zero".
type ProcessCountersMsg struct {
    PID                uint32
    StartTimeNs        uint64
    WindowEndNs        uint64
    SensitiveFileCount uint32
    CredChangeCount    uint32
    BytesSentKiB       uint32 // meaningful only when Flags&CountersFlagBytesSentActive != 0
    DroppedEvents      uint32
    SeqSignature       uint32
    Flags              uint32
}

// CountersFlagBytesSentActive: the sensor ran its byte-counting hook, so BytesSentKiB is MEASURED
// (0 = nothing sent). Without it BytesSentKiB is 0 meaning "no data" (kb_bridge.h KB_COUNTERS_FLAG_*).
const CountersFlagBytesSentActive uint32 = 0x1

// Sequence-signature bits (kb_evidence.h KB_SEQSIG_*).
const (
    SeqSigCredThenConnect   uint32 = 0x1
    SeqSigShellThenConnect  uint32 = 0x2
    SeqSigConnectThenMemExec uint32 = 0x4
)

// ProcessCountersHandler is an optional extension of MessageHandler, same
// pattern as ContainmentAckHandler: a handler that also implements it receives
// msg_type 11; others (and older kbd builds) simply ignore it.
type ProcessCountersHandler interface {
    OnProcessCounters(msg *ProcessCountersMsg)
}

type MessageHandler interface {
    OnProcessState(msg *ProcessStateMsg)
    OnZoneTransition(msg *ZoneTransitionMsg)
    OnProcessExit(msg *ProcessExitMsg)
    OnNetFlow(msg *NetFlowMsg)
}

func readFloat64(buf []byte, off int) (float64, int) {
    bits := binary.LittleEndian.Uint64(buf[off:])
    return math.Float64frombits(bits), off + 8
}

// Wire sizes below are derived from the actual C struct layout in
// kb_bridge.c (verified via sizeof(), not hand-counted from a doc —
// hand-counting is exactly how these numbers drifted last time).
// Both include the 4-byte header, since buf here is the full frame
// payload (header + body), not just the body.
//
//   kb_wire_process_state:   128 bytes  (was miscounted as 130)
//   kb_wire_zone_transition:  40 bytes
func parseProcessState(buf []byte) (*ProcessStateMsg, error) {
    const expected = 128 
    if len(buf) < expected {
        return nil, fmt.Errorf("process state: want %d bytes got %d", expected, len(buf))
    }
    off := 4 // skip header (magic+version+msg_type already validated)
    msg := &ProcessStateMsg{}

    msg.PID  = binary.LittleEndian.Uint32(buf[off:]); off += 4
    msg.PPID = binary.LittleEndian.Uint32(buf[off:]); off += 4
    msg.UID  = binary.LittleEndian.Uint32(buf[off:]); off += 4

    raw := buf[off : off+16]; off += 16
    for i, b := range raw { if b == 0 { raw = raw[:i]; break } }
    msg.Comm = string(raw)

    msg.StartTimeNs   = binary.LittleEndian.Uint64(buf[off:]); off += 8
    msg.LastUpdatedNs = binary.LittleEndian.Uint64(buf[off:]); off += 8

    for i := 0; i < DimCount; i++ {
        msg.DimScore[i], off = readFloat64(buf, off)
    }
    msg.CompositeScore,         off = readFloat64(buf, off)
    msg.EMAScore,               off = readFloat64(buf, off)
    msg.SyscallEntropyLifetime, off = readFloat64(buf, off)

    msg.Zone       = KBZone(binary.LittleEndian.Uint32(buf[off:])); off += 4
    msg.EventCount = binary.LittleEndian.Uint32(buf[off:])
    return msg, nil
}

func parseZoneTransition(buf []byte) (*ZoneTransitionMsg, error) {
    const expected = 40
    if len(buf) < expected {
        return nil, fmt.Errorf("zone transition: want %d bytes got %d", expected, len(buf))
    }
    off := 4
    msg := &ZoneTransitionMsg{}
    msg.PID         = binary.LittleEndian.Uint32(buf[off:]); off += 4
    msg.StartTimeNs = binary.LittleEndian.Uint64(buf[off:]); off += 8
    msg.FromZone    = KBZone(binary.LittleEndian.Uint32(buf[off:])); off += 4
    msg.ToZone      = KBZone(binary.LittleEndian.Uint32(buf[off:])); off += 4
    msg.Score,      off = readFloat64(buf, off)
    msg.TsNs        = binary.LittleEndian.Uint64(buf[off:])
    return msg, nil
}

func parseProcessExit(buf []byte) (*ProcessExitMsg, error) {
    const expected = 20
    if len(buf) < expected {
        return nil, fmt.Errorf("process exit: want %d bytes got %d", expected, len(buf))
    }
    off := 4 // skip header
    msg := &ProcessExitMsg{}
    msg.PID        = binary.LittleEndian.Uint32(buf[off:]); off += 4
    msg.ExitTimeNs = int64(binary.LittleEndian.Uint64(buf[off:])); off += 8
    msg.ExitCode   = binary.LittleEndian.Uint32(buf[off:])
    return msg, nil
}

func parseContainmentAck(buf []byte) (*ContainmentAckMsg, error) {
    const expected = 16 // hdr(4) + pid(4) + level(4) + decision(4)
    if len(buf) < expected {
        return nil, fmt.Errorf("containment ack: want %d bytes got %d", expected, len(buf))
    }
    off := 4 // skip header
    msg := &ContainmentAckMsg{}
    msg.PID      = binary.LittleEndian.Uint32(buf[off:]); off += 4
    msg.Level    = binary.LittleEndian.Uint32(buf[off:]); off += 4
    msg.Decision = binary.LittleEndian.Uint32(buf[off:])
    return msg, nil
}

func parseNetFlow(buf []byte) (*NetFlowMsg, error) {
    const expected = 24 // hdr(4) + pid(4) + daddr(4) + dport(2) + reserved(2) + ts_ns(8); must equal sizeof(struct kb_wire_net_flow)
    if len(buf) < expected {
        return nil, fmt.Errorf("net flow: want %d bytes got %d", expected, len(buf))
    }
    off := 4 // skip header
    msg := &NetFlowMsg{}
    msg.PID   = binary.LittleEndian.Uint32(buf[off:]); off += 4
    msg.Daddr = binary.LittleEndian.Uint32(buf[off:]); off += 4
    msg.Dport = binary.LittleEndian.Uint16(buf[off:]); off += 2
    off += 2 // reserved
    msg.TsNs  = binary.LittleEndian.Uint64(buf[off:])
    return msg, nil
}

func parseProcessCounters(buf []byte) (*ProcessCountersMsg, error) {
    const expected = 48 // hdr(4)+pid(4)+start(8)+window_end(8)+5*uint32(20)+flags(4); must equal sizeof(struct kb_wire_process_counters)
    if len(buf) < expected {
        return nil, fmt.Errorf("process counters: want %d bytes got %d", expected, len(buf))
    }
    off := 4 // skip header
    msg := &ProcessCountersMsg{}
    msg.PID = binary.LittleEndian.Uint32(buf[off:]); off += 4
    msg.StartTimeNs = binary.LittleEndian.Uint64(buf[off:]); off += 8
    msg.WindowEndNs = binary.LittleEndian.Uint64(buf[off:]); off += 8
    msg.SensitiveFileCount = binary.LittleEndian.Uint32(buf[off:]); off += 4
    msg.CredChangeCount = binary.LittleEndian.Uint32(buf[off:]); off += 4
    msg.BytesSentKiB = binary.LittleEndian.Uint32(buf[off:]); off += 4
    msg.DroppedEvents = binary.LittleEndian.Uint32(buf[off:]); off += 4
    msg.SeqSignature = binary.LittleEndian.Uint32(buf[off:]); off += 4
    msg.Flags = binary.LittleEndian.Uint32(buf[off:])
    return msg, nil
}

type Reader struct{ conn net.Conn; handler MessageHandler }

func NewReader(conn net.Conn, h MessageHandler) *Reader { return &Reader{conn, h} }

func (r *Reader) ReadLoop() error {
    for {
        var length uint32
        if err := binary.Read(r.conn, binary.LittleEndian, &length); err != nil {
            // io.EOF here means the peer closed exactly at a frame boundary:
            // an ordinary disconnect (sensor restart/stop), not an error.
            // A close inside the length prefix is io.ErrUnexpectedEOF and
            // still returned.
            if err == io.EOF {
                return nil
            }
            return err
        }
        if length == 0 || length > 65536 {
            return fmt.Errorf("invalid frame length %d", length)
        }
        buf := make([]byte, length)
        if _, err := io.ReadFull(r.conn, buf); err != nil {
            if err == io.EOF { // peer vanished after announcing a frame: truncated, a real fault
                err = io.ErrUnexpectedEOF
            }
            return err
        }
        if len(buf) < 4 { continue }

        magic   := binary.LittleEndian.Uint16(buf[0:2])
        version := buf[2]
        msgType := buf[3]

        if magic != WireMagic {
            frameCounters.badMagic.Add(1)
            continue // not KB frame
        }
        if version != WireVersion {
            frameCounters.versionMismatch.Add(1)
            return fmt.Errorf("wire version mismatch: got %d want %d", version, WireVersion)
        }
        noteFrame(msgType)

        switch msgType {
        case WireMsgProcessState:
            if msg, err := parseProcessState(buf); err == nil {
                r.handler.OnProcessState(msg)
            } else {
                noteParseFailed(msgType)
            }
        case WireMsgZoneTransition:
            if msg, err := parseZoneTransition(buf); err == nil {
                r.handler.OnZoneTransition(msg)
            } else {
                noteParseFailed(msgType)
            }
        case MsgTypeProcessExit:
            if msg, err := parseProcessExit(buf); err == nil {
                r.handler.OnProcessExit(msg)
            } else {
                noteParseFailed(msgType)
            }
        case WireMsgNetFlow:
            if msg, err := parseNetFlow(buf); err == nil {
                r.handler.OnNetFlow(msg)
            } else {
                noteParseFailed(msgType)
            }
        case MsgTypeProcessCounters:
            if h, ok := r.handler.(ProcessCountersHandler); ok {
                if msg, err := parseProcessCounters(buf); err == nil {
                    h.OnProcessCounters(msg)
                } else {
                    noteParseFailed(msgType)
                }
            }
        case MsgTypeContainmentAck:
            if h, ok := r.handler.(ContainmentAckHandler); ok {
                if msg, err := parseContainmentAck(buf); err == nil {
                    h.OnContainmentAck(msg)
                } else {
                    noteParseFailed(msgType)
                }
            }
        }
    }
}