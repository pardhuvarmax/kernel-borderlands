package main

import (
	"context"
	"fmt"
	"os"
	"time"

	pb "github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/proto"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// socketPath is the UDS kbd binds its gRPC server on (internal/ipc.SocketGRPC
// in kb-control-plane). All KernelBorderlands RPCs — including the ones
// kbctl calls — are multiplexed over this single socket; there is no
// separate TCP listener.
var socketPath string

var rootCmd = &cobra.Command{
	Use:   "kbctl",
	Short: "Kernel Borderlands control plane CLI",
	Long: `kbctl is the command-line control utility for Kernel Borderlands.
It talks to the kbd control plane daemon over gRPC on its Unix domain
socket (default /run/kb/kba.sock).`,
}

func init() {
	rootCmd.PersistentFlags().StringVar(&socketPath, "socket", "/run/kb/kba.sock",
		"path to kbd's gRPC Unix domain socket")

	rootCmd.AddCommand(policyCmd)
	rootCmd.AddCommand(workloadCmd)
	rootCmd.AddCommand(zoneCmd)
	rootCmd.AddCommand(processCmd)
	rootCmd.AddCommand(auditCmd)
	rootCmd.AddCommand(statsCmd)
	rootCmd.AddCommand(sshCmd)
	rootCmd.AddCommand(dashboardCmd)
	rootCmd.AddCommand(tuiCmd)
	rootCmd.AddCommand(upCmd)
	rootCmd.AddCommand(downCmd)
	rootCmd.AddCommand(statusCmd)
}

// maxRecvBytes is the largest reply kbctl accepts from kbd. gRPC's default is
// 4 MiB, but `audit export` returns the whole hash-chained audit log in one
// message and that log only grows: a long observe-only capture reached 5.2 MB
// and the export failed with "received message larger than max". kbd's server
// does not limit what it sends. The real fix for an unbounded log is a
// streaming or paged export RPC (a proto change); until then this is a ceiling
// well above any realistic log, not a design limit.
const maxRecvBytes = 512 << 20

// dial connects to kbd over its UDS gRPC socket. Every subcommand calls
// this rather than dialing independently, so the --socket flag and
// timeout behavior stay consistent across the whole CLI.
func dial() (*grpc.ClientConn, pb.KernelBorderlandsClient, error) {
	target := fmt.Sprintf("unix://%s", socketPath)
	conn, err := grpc.NewClient(target,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxRecvBytes)))
	if err != nil {
		return nil, nil, fmt.Errorf("dial %s: %w", target, err)
	}
	return conn, pb.NewKernelBorderlandsClient(conn), nil
}

func withTimeout() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 10*time.Second)
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
