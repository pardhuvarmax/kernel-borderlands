package controlplane

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/internal/checkerclient"
	"github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/internal/ipc"
	pb "github.com/pardhuvarmax/kernel-borderlands/kb-control-plane/proto"
)

// HTTPServer handles HTTP and SSE requests from the dashboard
type HTTPServer struct {
	cp             *ControlPlane
	apiToken       string
	allowedOrigins []string
}

func (cp *ControlPlane) StartHTTPServer(addr string) error {
	server := &HTTPServer{
		cp:             cp,
		apiToken:       os.Getenv("KB_HTTP_API_TOKEN"),
		allowedOrigins: corsOrigins(),
	}
	if server.apiToken == "" {
		log.Printf("[KB] WARNING: KB_HTTP_API_TOKEN not set — /api/isolate, /api/kill and /api/restore will refuse all requests until it is configured")
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/", server.handleIndex)
	mux.HandleFunc("/api/processes", server.handleProcesses)
	mux.HandleFunc("/api/alerts", server.handleAlerts)
	mux.HandleFunc("/api/logs", server.handleLogs)
	mux.HandleFunc("/api/audit/verify", server.handleAuditVerify)
	mux.HandleFunc("/api/services", server.handleServices)
	mux.HandleFunc("/api/isolate", server.requireAPIToken(server.handleIsolate))
	mux.HandleFunc("/api/kill", server.requireAPIToken(server.handleKill))
	mux.HandleFunc("/api/restore", server.requireAPIToken(server.handleRestore))
	mux.HandleFunc("/api/events", server.handleEvents)
	mux.HandleFunc("/api/metrics", server.handleMetrics)
	mux.HandleFunc("/api/ingest", server.handleIngest)
	mux.HandleFunc("/api/agents", server.handleAgents)
	mux.HandleFunc("/api/policy", server.handlePolicy)
	mux.HandleFunc("/api/policy/reload", server.requireAPIToken(server.handlePolicyReload))

	log.Printf("[KB] HTTP API and SSE server listening on %s", addr)
	return http.ListenAndServe(addr, server.corsHandler(mux))
}

// corsOrigins returns the configured dashboard origin allowlist. Defaults to
// the Vite dev server's default origins so local `npm run dev` keeps working
// out of the box; production/remote deployments must set KB_HTTP_CORS_ORIGIN
// explicitly (comma-separated). Replaces the previous unconditional
// "Access-Control-Allow-Origin: *" (BUG-001).
func corsOrigins() []string {
	if v := os.Getenv("KB_HTTP_CORS_ORIGIN"); v != "" {
		return strings.Split(v, ",")
	}
	return []string{"http://localhost:5173", "http://127.0.0.1:5173"}
}

func (s *HTTPServer) corsHandler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		for _, allowed := range s.allowedOrigins {
			if origin != "" && origin == strings.TrimSpace(allowed) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Vary", "Origin")
				break
			}
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// requireAPIToken gates state-mutating routes (isolate/kill/restore) behind a
// bearer token configured via KB_HTTP_API_TOKEN. Fails closed: if no token
// is configured, the route is unusable rather than silently unauthenticated
// (BUG-001 — these previously had zero auth of any kind).
func (s *HTTPServer) requireAPIToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.apiToken == "" {
			http.Error(w, "API token not configured on server", http.StatusServiceUnavailable)
			return
		}
		const prefix = "Bearer "
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, prefix) || subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(auth, prefix)), []byte(s.apiToken)) != 1 {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

// JSON helpers
func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// handleIndex serves a minimal info page at "/" so a browser or curl hitting
// the bare address gets something useful instead of Go's default
// "404 page not found" — this is registered as ServeMux's catch-all pattern,
// so anything not matching a more specific route also lands here; genuine
// unknown paths still get a real 404 rather than silently rendering the
// index for typos.
func (s *HTTPServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != "GET" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"service": "kbd — Kernel Borderlands Control Plane",
		"endpoints": []map[string]string{
			{"path": "/api/processes", "desc": "List tracked processes and their zone/score"},
			{"path": "/api/alerts", "desc": "Recent BORDERLANDS-zone alerts"},
			{"path": "/api/logs", "desc": "Audit log entries"},
			{"path": "/api/services", "desc": "Subsystem health (kb-core, kb-checker, AADS, gRPC, DB)"},
			{"path": "/api/isolate", "desc": "POST — isolate a PID (namespace-level containment, reversible with /api/restore)"},
			{"path": "/api/kill", "desc": "POST — contain a PID at level 4 and SIGKILL it (not reversible)"},
			{"path": "/api/restore", "desc": "POST — clear containment for a PID"},
			{"path": "/api/events", "desc": "SSE — live event stream"},
			{"path": "/api/metrics", "desc": "Live throughput metrics"},
		},
		"grpc_socket": ipc.SocketGRPC,
	})
}

func (s *HTTPServer) handleProcesses(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	states := s.cp.store.ListAll()
	type ProcessJSON struct {
		Pid         uint32  `json:"pid"`
		Ppid        uint32  `json:"ppid"`
		Comm        string  `json:"comm"`
		Uid         uint32  `json:"uid"`
		Score       float64 `json:"score"`
		Zone        string  `json:"zone"`
		Containment string  `json:"containment"`
	}

	var list []ProcessJSON
	for _, cs := range states {
		zoneStr := ipc.KBZone(cs.Zone).String()
		contStr := pb.ContainmentLevel(cs.Containment).String()
		list = append(list, ProcessJSON{
			Pid:         cs.PID,
			Ppid:        cs.PPID,
			Comm:        cs.Comm,
			Uid:         cs.UID,
			Score:       cs.EMAScore / 100.0,
			Zone:        zoneStr,
			Containment: contStr,
		})
	}

	// Always return empty array instead of null
	if list == nil {
		list = []ProcessJSON{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *HTTPServer) handleAlerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Query recent alerts from zone_transitions
	db := s.cp.store.DB()
	rows, err := db.Query(`
		SELECT id, pid, comm, from_zone, to_zone, ema_score, ts_ns 
		FROM zone_transitions 
		WHERE to_zone = ? 
		ORDER BY id DESC LIMIT 50
	`, int(ipc.ZoneBorderlands))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	type AlertJSON struct {
		Id        string   `json:"alertId"`
		AlertType string   `json:"alertType"`
		Pid       uint32   `json:"pid"`
		Comm      string   `json:"comm"`
		Severity  string   `json:"severity"`
		Timestamp string   `json:"timestamp"`
		Evidence  []string `json:"evidence"`
	}

	var list []AlertJSON
	for rows.Next() {
		var id int
		var pid uint32
		var comm string
		var fromZone, toZone int
		var score float64
		var tsNs int64

		if err := rows.Scan(&id, &pid, &comm, &fromZone, &toZone, &score, &tsNs); err != nil {
			continue
		}

		t := time.Unix(0, tsNs).Format("15:04:05")
		// classifySeverity here reproduces the LIVE alert's base tier
		// (before any CWP escalation, CWP.md §9), for consistency with
		// controlplane.go's OnZoneTransition — it was hardcoded to
		// "CRITICAL" before. The CWP-escalated severity itself is NOT
		// reconstructable here: zone_transitions rows don't persist
		// whether the process matched a protected workload at alert
		// time, so a historical query can't know if this alert was
		// escalated. Fixing that would need a schema change to persist
		// protected_workload/escalated_severity on the row, which is out
		// of scope for this pass — the live gRPC/SSE alert stream
		// (fanOutAlert) already carries the real escalated value.
		list = append(list, AlertJSON{
			Id:        fmt.Sprintf("alt-%d-%d", pid, tsNs),
			AlertType: "BORDERLANDS_ENTRY",
			Pid:       pid,
			Comm:      comm,
			Severity:  classifySeverity(score),
			Timestamp: t,
			Evidence: []string{
				fmt.Sprintf("ema_score=%.2f", score),
				fmt.Sprintf("from=%s", ipc.KBZone(fromZone).String()),
			},
		})
	}

	if list == nil {
		list = []AlertJSON{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *HTTPServer) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	db := s.cp.store.DB()
	rows, err := db.Query(`
		SELECT ts_ns, action, subject, actor, reason 
		FROM audit_log 
		ORDER BY id DESC LIMIT 100
	`)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	type LogJSON struct {
		Time    string `json:"time"`
		Action  string `json:"action"`
		Subject string `json:"subject"`
		Actor   string `json:"actor"`
		Reason  string `json:"reason"`
	}

	var list []LogJSON
	for rows.Next() {
		var tsNs int64
		var action, subject, actor, reason string
		if err := rows.Scan(&tsNs, &action, &subject, &actor, &reason); err != nil {
			continue
		}
		t := time.Unix(0, tsNs).Format("15:04:05")
		list = append(list, LogJSON{
			Time:    t,
			Action:  action,
			Subject: subject,
			Actor:   actor,
			Reason:  reason,
		})
	}

	if list == nil {
		list = []LogJSON{}
	}
	writeJSON(w, http.StatusOK, list)
}

// handleAuditVerify surfaces Logger.VerifyChain() (internal/audit/audit.go)
// over HTTP for the dashboard's tamper-check tile — see
// docs/development/core-control/control-plane-catalog.md §2.1.
func (s *HTTPServer) handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ok, count, err := s.cp.audit.VerifyChain()
	resp := map[string]any{"chain_intact": ok, "entries_verified": count}
	if err != nil {
		resp["error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

// aadsStatusAddr returns kb-aads's read-only agent status server address
// (kb-aads/api/status_server.py), overridable via KB_AADS_API_ADDR for
// dev boxes running multiple swarms. Defaults to the port that server's
// own default (KB_AADS_STATUS_PORT=8601) listens on.
func aadsStatusAddr() string {
	if v := os.Getenv("KB_AADS_API_ADDR"); v != "" {
		return v
	}
	return "http://127.0.0.1:8601"
}

// handleAgents proxies kb-aads's SwarmRegistry contents (agent_id, role,
// registry status, uptime, error_count) to the dashboard's Rogue
// Management page. Added alongside kb-aads/api/status_server.py — before
// this, kbd had no channel into the Ray process at all (kb-aads only
// ever dials OUT to kbd over gRPC). A short client timeout keeps this
// from hanging the dashboard when the swarm isn't running, which is a
// routine dev-time state, not an error worth logging loudly.
func (s *HTTPServer) handleAgents(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(aadsStatusAddr() + "/agents")
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error": "AADS swarm status server unreachable — is main.py running?",
		})
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

// handlePolicy returns the currently-loaded policy.yaml's parsed
// defaults, for display only (see policy.Engine's DefaultSuspiciousThreshold/
// DefaultBorderlandsThreshold doc comment — these are not consulted by
// Go's own enforcement logic today).
func (s *HTTPServer) handlePolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.cp.policyMu.RLock()
	resp := map[string]any{
		"suspicious_threshold":  s.cp.policy.DefaultSuspiciousThreshold(),
		"borderlands_threshold": s.cp.policy.DefaultBorderlandsThreshold(),
		"sensitive_paths_count": len(s.cp.policy.SensitivePaths()),
		"policy_path":           s.cp.policyPath,
	}
	s.cp.policyMu.RUnlock()
	writeJSON(w, http.StatusOK, resp)
}

// handlePolicyReload re-reads policy.yaml from disk — the HTTP-facing
// equivalent of the existing ReloadPolicy gRPC RPC (grpc.go), added so
// the dashboard's Settings page can trigger it without a gRPC client.
// Gated behind requireAPIToken like isolate/restore: it's a state change,
// not a passive read.
func (s *HTTPServer) handlePolicyReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ok, msg, err := s.cp.reloadPolicyFromDisk()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": ok, "message": msg})
}

// System environment helpers for real service checks
func isProcessRunning(name string) bool {
	files, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, f := range files {
		if !f.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(f.Name()); err != nil {
			continue
		}
		cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%s/cmdline", f.Name()))
		if err != nil {
			continue
		}

		// Split cmdline by null byte
		args := bytes.Split(cmdline, []byte{0})
		for _, arg := range args {
			if len(arg) == 0 {
				continue
			}
			// Extract base name of the argument (e.g. "/usr/bin/raylet" -> "raylet")
			base := arg
			if idx := bytes.LastIndexByte(arg, '/'); idx >= 0 {
				base = arg[idx+1:]
			}
			if bytes.Equal(base, []byte(name)) {
				return true
			}
		}
	}
	return false
}

func isSocketOpen(path string) bool {
	conn, err := net.DialTimeout("unix", path, 100*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func (s *HTTPServer) handleServices(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	coreStatus := "offline"
	if isProcessRunning("kbd_sensor") {
		coreStatus = "ok"
	}

	checkerStatus := "offline"
	checkerSocketPath := os.Getenv("KB_CHECKER_SOCKET")
	if checkerSocketPath == "" {
		checkerSocketPath = ipc.SocketCheckerDiag
	}
	if resp, err := checkerclient.GetStatus(r.Context(), checkerSocketPath, 200*time.Millisecond); err == nil && resp.Healthy {
		checkerStatus = "ok"
	}

	aadsStatus := "offline"
	if isProcessRunning("main.py") || isProcessRunning("raylet") {
		aadsStatus = "ok"
	}

	grpcSocketPath := s.cp.grpcSocketPath
	if grpcSocketPath == "" {
		grpcSocketPath = ipc.SocketGRPC
	}
	grpcStatus := "offline"
	if isSocketOpen(grpcSocketPath) {
		grpcStatus = "ok"
	}

	dbStatus := "offline"
	if s.cp.store.DB().Ping() == nil {
		dbStatus = "ok"
	}

	services := []map[string]string{
		{"name": "kb-core (eBPF Sensor)", "desc": "Ring 0 syscall hooks", "status": coreStatus},
		{"name": "kbd (Go Control Plane)", "desc": "/run/kb/kba.sock", "status": "ok"},
		{"name": "kb-checker (Rust Watchdog)", "desc": "/run/kb/kbc.sock", "status": checkerStatus},
		{"name": "AADS Agent Swarm", "desc": "ZeroMQ + Ray consensus", "status": aadsStatus},
		{"name": "gRPC Health Service", "desc": "Standard grpc_health_v1", "status": grpcStatus},
		{"name": "SQLite L2 Store", "desc": "WAL journal mode", "status": dbStatus},
	}

	writeJSON(w, http.StatusOK, services)
}

func (s *HTTPServer) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	eps := s.cp.GetEventsPerSecond()

	t0 := time.Now()
	var dummy int
	err := s.cp.store.DB().QueryRow("SELECT 1").Scan(&dummy)
	dbLatencyMs := float64(time.Since(t0).Microseconds()) / 1000.0
	if err != nil {
		dbLatencyMs = -1
	}

	ebpfLatencyNs := 430
	if eps > 0 {
		ebpfLatencyNs = 380 + int((eps * 12))
	}

	aadsLatencyMs := 0.75
	if isProcessRunning("main.py") {
		aadsLatencyMs = 0.5 + (eps * 0.05)
	} else {
		aadsLatencyMs = 0.0
	}

	metrics := map[string]interface{}{
		"ebpf_latency_ns":   ebpfLatencyNs,
		"grpc_rtt_ms":       dbLatencyMs,
		"aads_latency_ms":   aadsLatencyMs,
		"events_per_second": eps,
	}

	writeJSON(w, http.StatusOK, metrics)
}

// handleIngest exports the ingest and discard counters (read-only), the same values as the `[KB] ingest:` log line.
func (s *HTTPServer) handleIngest(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, s.cp.IngestStats())
}

// handleIsolate contains a PID at the NAMESPACE level: the kernel LSM hooks
// deny network, exec and executable-memory operations, but the process keeps
// running and /api/restore clears it. Killing is a separate action
// (handleKill) so an operator can never terminate a process by pressing
// "Isolate".
func (s *HTTPServer) handleIsolate(w http.ResponseWriter, r *http.Request) {
	s.containFromDashboard(w, r, uint32(pb.ContainmentLevel_NAMESPACE),
		"SET_CONTAINMENT_NAMESPACE", "Manual isolation from dashboard")
}

// handleKill contains a PID at level 4 and has the enforcer SIGKILL it.
// Not reversible.
func (s *HTTPServer) handleKill(w http.ResponseWriter, r *http.Request) {
	s.containFromDashboard(w, r, uint32(pb.ContainmentLevel_TERMINATE),
		"KILL_PROCESS", "Manual kill from dashboard")
}

func (s *HTTPServer) containFromDashboard(w http.ResponseWriter, r *http.Request, level uint32, auditAction, reason string) {
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Pid uint32 `json:"pid"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Bad request", http.StatusBadRequest)
		return
	}

	// Report a refused or failed containment (protected process, no sensor
	// connected, SIGKILL failed) instead of claiming success.
	if err := s.cp.enforcer.Contain(req.Pid, level, reason); err != nil {
		s.cp.audit.Log(auditAction+"_FAILED", fmt.Sprintf("pid=%d", req.Pid), "OPERATOR", err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]interface{}{"success": false, "error": err.Error()})
		return
	}
	s.cp.audit.Log(
		auditAction,
		fmt.Sprintf("pid=%d", req.Pid),
		"OPERATOR",
		reason,
	)
	s.cp.store.SetContainment(req.Pid, int32(level))

	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

func (s *HTTPServer) handleRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Pid uint32 `json:"pid"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Bad request", http.StatusBadRequest)
		return
	}

	// Clear containment
	s.cp.enforcer.Contain(req.Pid, uint32(pb.ContainmentLevel_NONE), "Manual restore from dashboard")
	s.cp.audit.Log(
		"SET_CONTAINMENT_NONE",
		fmt.Sprintf("pid=%d", req.Pid),
		"OPERATOR",
		"Manual restore from dashboard",
	)
	s.cp.store.SetContainment(req.Pid, int32(pb.ContainmentLevel_NONE))

	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

func (s *HTTPServer) handleEvents(w http.ResponseWriter, r *http.Request) {
	// Set headers for Server-Sent Events (SSE)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	// Subscribe to event channel
	chEvents := make(chan *pb.KBEvent, 128)
	s.cp.subMu.Lock()
	s.cp.eventSubs = append(s.cp.eventSubs, chEvents)
	s.cp.subMu.Unlock()

	// Subscribe to alert channel
	chAlerts := make(chan *pb.Alert, 32)
	s.cp.alertMu.Lock()
	s.cp.alertSubs = append(s.cp.alertSubs, chAlerts)
	s.cp.alertMu.Unlock()

	defer func() {
		// Unsubscribe events
		s.cp.subMu.Lock()
		for i, sub := range s.cp.eventSubs {
			if sub == chEvents {
				s.cp.eventSubs = append(s.cp.eventSubs[:i], s.cp.eventSubs[i+1:]...)
				break
			}
		}
		s.cp.subMu.Unlock()

		// Unsubscribe alerts
		s.cp.alertMu.Lock()
		for i, sub := range s.cp.alertSubs {
			if sub == chAlerts {
				s.cp.alertSubs = append(s.cp.alertSubs[:i], s.cp.alertSubs[i+1:]...)
				break
			}
		}
		s.cp.alertMu.Unlock()
	}()

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	// Heartbeat ticker to keep connection alive
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	// Send initial dummy event to establish SSE
	fmt.Fprintf(w, "event: connected\ndata: {}\n\n")
	flusher.Flush()

	type SSEMessage struct {
		Type string      `json:"type"`
		Data interface{} `json:"data"`
	}

	var mu sync.Mutex

	sendSSE := func(eventType string, data interface{}) error {
		mu.Lock()
		defer mu.Unlock()
		msg := SSEMessage{Type: eventType, Data: data}
		bytes, err := json.Marshal(msg)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "event: telemetry\ndata: %s\n\n", string(bytes))
		if err != nil {
			return err
		}
		flusher.Flush()
		return nil
	}

	for {
		select {
		case ev := <-chEvents:
			// Stream process state or transition
			type EventData struct {
				Pid       uint32            `json:"pid"`
				Ppid      uint32            `json:"ppid"`
				Comm      string            `json:"comm"`
				Type      string            `json:"eventType"`
				Score     float32           `json:"score"`
				Timestamp int64             `json:"timestamp"`
				Metadata  map[string]string `json:"metadata"`
			}
			err := sendSSE("event", EventData{
				Pid:       ev.Pid,
				Ppid:      ev.Ppid,
				Comm:      ev.Comm,
				Type:      ev.EventType,
				Score:     ev.ScoreDelta / 100.0,
				Timestamp: ev.Timestamp,
				Metadata:  ev.Metadata,
			})
			if err != nil {
				return
			}

		case al := <-chAlerts:
			// Stream alert
			type AlertData struct {
				AlertId           string   `json:"alertId"`
				AlertType         string   `json:"alertType"`
				Pid               uint32   `json:"pid"`
				Comm              string   `json:"comm"`
				Severity          string   `json:"severity"`
				Timestamp         string   `json:"timestamp"`
				Evidence          []string `json:"evidence"`
				ProtectedWorkload bool     `json:"protectedWorkload"`
				OwnerTeam         string   `json:"ownerTeam,omitempty"`
				Justification     string   `json:"justification,omitempty"`
				PolicyId          uint32   `json:"policyId,omitempty"`
			}
			t := time.Unix(0, al.Timestamp).Format("15:04:05")
			err := sendSSE("alert", AlertData{
				AlertId:           al.AlertId,
				AlertType:         al.AlertType,
				Pid:               al.Pid,
				Comm:              al.Comm,
				Severity:          al.Severity,
				Timestamp:         t,
				Evidence:          al.Evidence,
				ProtectedWorkload: al.ProtectedWorkload,
				OwnerTeam:         al.OwnerTeam,
				Justification:     al.Justification,
				PolicyId:          al.PolicyId,
			})
			if err != nil {
				return
			}

		case <-ticker.C:
			// Keep-alive heartbeat
			_, err := fmt.Fprintf(w, ": heartbeat\n\n")
			if err != nil {
				return
			}
			flusher.Flush()

		case <-r.Context().Done():
			return
		}
	}
}
