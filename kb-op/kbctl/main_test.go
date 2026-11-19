package main

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pb "github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/proto"
	"google.golang.org/grpc"
)

// bigAuditServer answers ExportAuditLog with an audit log larger than gRPC's
// default 4 MiB client receive limit, as a long-running kbd's log becomes.
type bigAuditServer struct {
	pb.UnimplementedKernelBorderlandsServer
	entries int
}

func (s bigAuditServer) ExportAuditLog(context.Context, *pb.Empty) (*pb.AuditExportResponse, error) {
	reason := strings.Repeat("r", 200)
	out := make([]*pb.AuditEntry, 0, s.entries)
	for i := 0; i < s.entries; i++ {
		out = append(out, &pb.AuditEntry{TsNs: int64(i), Action: "OBSERVE_ONLY_WOULD_TERMINATE",
			Subject: "pid", Actor: "kbd", Reason: reason, PrevHash: strings.Repeat("a", 64), EntryHash: strings.Repeat("b", 64)})
	}
	return &pb.AuditExportResponse{Entries: out}, nil
}

// A real capture's audit log reached 5.2 MB and `kbctl audit export` failed with
// "received message larger than max (5215879 vs. 4194304)" because dial() used the
// default receive limit. The export must work for an audit log well past 4 MiB.
func TestDialReceivesAuditLogLargerThanDefaultLimit(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "kba.sock")
	lis, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	svc := bigAuditServer{entries: 20000} // about 6 MB on the wire
	pb.RegisterKernelBorderlandsServer(srv, svc)
	go srv.Serve(lis)
	defer srv.Stop()

	old := socketPath
	socketPath = sock
	defer func() { socketPath = old }()

	conn, client, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	resp, err := client.ExportAuditLog(ctx, &pb.Empty{})
	if err != nil {
		t.Fatalf("export of a >4 MiB audit log failed: %v", err)
	}
	if len(resp.Entries) != svc.entries {
		t.Fatalf("got %d entries, want %d", len(resp.Entries), svc.entries)
	}
}
