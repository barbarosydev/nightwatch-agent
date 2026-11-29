package server

import (
	"bytes"
	"context"
	"embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/barbarosydev/nightwatch-agent/internal/audit"
	"github.com/barbarosydev/nightwatch-agent/internal/engine"
	"github.com/barbarosydev/nightwatch-agent/internal/simulator"
	"github.com/barbarosydev/nightwatch-agent/internal/vonage"
)

//go:embed web/*
var webFS embed.FS

// SQLPreset describes a read-only SQL query shortcut in the SQL console tab.
type SQLPreset struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	SQL   string `json:"sql"`
}

var sqlPresets = []SQLPreset{
	{
		ID:    "last24h",
		Title: "Decisions by tool (24h)",
		SQL:   "SELECT tool, lane, count() AS n, countIf(paged) AS pages, round(quantile(0.5)(latency_ms), 1) AS p50_ms FROM triage WHERE ts > now() - INTERVAL 1 DAY GROUP BY tool, lane ORDER BY n DESC",
	},
	{
		ID:    "rollups",
		Title: "Hourly rollup MV (90d TTL)",
		SQL:   "SELECT toString(hour_bucket) AS hour, station, tool, countMerge(events_state) AS events, sumMerge(paged_state) AS pages, round(quantilesMerge(0.5, 0.95)(latency_q_state)[1], 1) AS p50_ms, round(quantilesMerge(0.5, 0.95)(latency_q_state)[2], 1) AS p95_ms, sumMapMerge(pii_map_state) AS pii_redacted FROM triage_rollups_hourly GROUP BY hour, station, tool ORDER BY hour DESC LIMIT 24",
	},
	{
		ID:    "pii",
		Title: "Redacted PII categories",
		SQL:   "SELECT k AS category, sum(v) AS redacted_count FROM triage ARRAY JOIN mapKeys(pii_counts) AS k, mapValues(pii_counts) AS v GROUP BY category ORDER BY redacted_count DESC",
	},
	{
		ID:    "recent",
		Title: "Recent audit records",
		SQL:   "SELECT toString(ts) AS ts, incident_id, station, tool, lane, paged, latency_ms, substring(hash, 1, 12) AS hash_prefix FROM triage ORDER BY ts DESC LIMIT 20",
	},
	{
		ID:    "chain",
		Title: "SHA-256 chain links (SQL)",
		SQL:   "SELECT toString(ts) AS ts, incident_id, substring(prev_hash, 1, 10) AS prev_link, substring(hash, 1, 10) AS hash_link, if(prev_hash = lagInFrame(hash, 1, '') OVER (ORDER BY ts ASC, incident_id ASC), 'ok', 'BROKEN') AS link_status FROM triage ORDER BY ts DESC, incident_id DESC LIMIT 20",
	},
	{
		ID:    "outbox",
		Title: "Outbound SMS & Voice SLA",
		SQL:   "SELECT channel, status, count() AS n FROM (SELECT message_id, argMax(channel, recorded_at) AS channel, argMax(status, recorded_at) AS status FROM outbox GROUP BY message_id) GROUP BY channel, status ORDER BY n DESC",
	},
}

const (
	approvalRateLimitMax    = 20
	approvalRateLimitWindow = time.Minute
)

// Server serves the zero-CDN strict-CSP local console and loopback CLI proxy API.
type Server struct {
	eng  *engine.Engine
	mux  *http.ServeMux
	addr string

	rateMu        sync.Mutex
	approvalTimes []time.Time
}

// New constructs the embedded HTTP server bound to loopback (default 127.0.0.1:8000).
func New(addr string, eng *engine.Engine) *Server {
	s := &Server{
		eng:  eng,
		mux:  http.NewServeMux(),
		addr: addr,
	}
	s.routes()
	return s
}

// Handler returns the root http.Handler wrapped with strict security headers,
// loopback Host validation (DNS-rebinding defense), and same-origin checks on mutating routes.
func (s *Server) Handler() http.Handler {
	return securityHeaders(s.mux)
}

func (s *Server) allowApprovalRequest(now time.Time) bool {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	cutoff := now.Add(-approvalRateLimitWindow)
	kept := s.approvalTimes[:0]
	for _, ts := range s.approvalTimes {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= approvalRateLimitMax {
		s.approvalTimes = kept
		return false
	}
	s.approvalTimes = append(kept, now)
	return true
}

// ListenAndServe starts the local HTTP server and shuts it down cleanly when ctx cancels.
func (s *Server) ListenAndServe(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	}()
	err := srv.ListenAndServe()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func isLoopbackHostname(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "" {
		return false
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	if h == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.IsLoopback()
}

func isValidLoopbackHostHeader(rawHost string) bool {
	if rawHost == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(rawHost); err == nil {
		return isLoopbackHostname(h)
	}
	return isLoopbackHostname(rawHost)
}

func normalizeAuthority(rawHost, scheme string) (string, string, bool) {
	rawHost = strings.TrimSpace(rawHost)
	if rawHost == "" {
		return "", "", false
	}
	var host, port string
	if h, p, err := net.SplitHostPort(rawHost); err == nil {
		host, port = h, p
	} else {
		host = rawHost
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	host = strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(host), "]"), "[")
	if !isLoopbackHostname(host) || port == "" {
		return "", "", false
	}
	return host, port, true
}

func isSameOrigin(originHeader string, r *http.Request) bool {
	u, err := url.Parse(originHeader)
	if err != nil || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	expectedScheme := "http"
	if r.TLS != nil {
		expectedScheme = "https"
	}
	if !strings.EqualFold(u.Scheme, expectedScheme) {
		return false
	}
	origHost, origPort, ok1 := normalizeAuthority(u.Host, expectedScheme)
	reqHost, reqPort, ok2 := normalizeAuthority(r.Host, expectedScheme)
	return ok1 && ok2 && origHost == reqHost && origPort == reqPort
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")

		if !isValidLoopbackHostHeader(r.Host) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "loopback Host header required"})
			return
		}
		if isMutatingMethod(r.Method) {
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
				if !isSameOrigin(origin, r) {
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin request blocked"})
					return
				}
			}
			if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-site request blocked"})
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) routes() {
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		panic(err)
	}
	fileSrv := http.FileServer(http.FS(sub))
	s.mux.Handle("/", fileSrv)

	s.mux.HandleFunc("/api/health", s.handleHealth)
	s.mux.HandleFunc("/api/state", s.handleState)
	s.mux.HandleFunc("/api/events", s.handleEvents)
	s.mux.HandleFunc("/api/simulate", s.handleSimulate)
	s.mux.HandleFunc("/api/simulate/pause", s.handleSimulatePause)
	s.mux.HandleFunc("/api/approvals/", s.handleApprovalAction)
	s.mux.HandleFunc("/api/page/ack", s.handlePageAck)
	s.mux.HandleFunc("/api/outbox", s.handleOutbox)
	s.mux.HandleFunc("/api/outbox/flush", s.handleOutboxFlush)
	s.mux.HandleFunc("/api/reports/summary", s.handleReportSummary)
	s.mux.HandleFunc("/api/report/export", s.handleReportExport)
	s.mux.HandleFunc("/api/audit/verify", s.handleAuditVerify)
	s.mux.HandleFunc("/api/policy/replay", s.handlePolicyReplay)
	s.mux.HandleFunc("/api/sql/presets", s.handleSQLPresets)
	s.mux.HandleFunc("/api/query", s.handleQuery)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) handleState(w http.ResponseWriter, _ *http.Request) {
	snap := s.eng.LiveSnapshot()
	snap["scenarios"] = simulator.Scenarios
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := s.eng.Subscribe()
	defer s.eng.Unsubscribe(ch)

	_, _ = fmt.Fprintf(w, "event: ready\ndata: ok\n\n")
	flusher.Flush()

	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev := <-ch:
			_, _ = fmt.Fprintf(w, "event: update\ndata: %s\n\n", ev)
			flusher.Flush()
		case <-heartbeat.C:
			_, _ = fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (s *Server) handleSimulate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var body struct {
		Scenario string `json:"scenario"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
	if body.Scenario == "" {
		body.Scenario = "random"
	}
	if !s.eng.TriggerScenario(body.Scenario) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "simulator is not active in --source mode"})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "triggered", "scenario": body.Scenario})
}

func (s *Server) handleSimulatePause(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var body struct {
		Paused bool `json:"paused"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	s.eng.SetSimulatorPaused(body.Paused)
	writeJSON(w, http.StatusOK, map[string]bool{"paused": body.Paused})
}

func (s *Server) handleApprovalAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	if !s.allowApprovalRequest(time.Now()) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many approval requests; retry shortly"})
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/approvals/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) < 2 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expected /api/approvals/{id}/{step-up|voice|decide}"})
		return
	}
	incID, action := parts[0], parts[1]

	switch action {
	case "step-up":
		pa, err := s.eng.StartApprovalStepUp(r.Context(), incID)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, pa)

	case "voice":
		if err := s.eng.TriggerApprovalVoiceFallback(r.Context(), incID); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "voice_triggered"})

	case "decide":
		var req struct {
			Action string `json:"action"`
			Code   string `json:"code"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		pa, err := s.eng.DecideApproval(r.Context(), incID, req.Action, req.Code)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, pa)

	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown approval action"})
	}
}

func (s *Server) handlePageAck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Ref     string `json:"ref"`
		Channel string `json:"channel"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if s.eng.Outbox() == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no active outbox"})
		return
	}
	if req.Channel == "" {
		req.Channel = "local_console"
	}
	incID, ok := s.eng.Outbox().Ack(req.Ref, req.Channel)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": fmt.Sprintf("no pending alert matching %q", req.Ref)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "acked", "incident_id": incID})
}

func (s *Server) handleOutbox(w http.ResponseWriter, _ *http.Request) {
	if s.eng.Outbox() == nil {
		writeJSON(w, http.StatusOK, vonage.OutboxSnapshot{Messages: []vonage.OutboundMessage{}})
		return
	}
	writeJSON(w, http.StatusOK, s.eng.Outbox().Snapshot(25))
}

func (s *Server) handleOutboxFlush(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	sent := 0
	if s.eng.Outbox() != nil {
		sent = s.eng.Outbox().Flush(r.Context(), true)
	}
	writeJSON(w, http.StatusOK, map[string]int{"sent": sent})
}

func (s *Server) handleReportSummary(w http.ResponseWriter, r *http.Request) {
	if s.eng.Store() == nil {
		writeJSON(w, http.StatusOK, audit.Summary{ByTool: []audit.ToolCount{}, PIITotals: map[string]uint64{}})
		return
	}
	since := ParseHumanDuration(r.URL.Query().Get("since"), 24*time.Hour)
	sum, err := s.eng.Store().ReportSummary(since)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to generate report summary"})
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

// sanitizeCSVCell neutralizes spreadsheet formula injection in exported CSV cells.
func sanitizeCSVCell(cell string) string {
	if cell == "" {
		return cell
	}
	switch cell[0] {
	case '=', '+', '@', '\t', '\r':
		return "'" + cell
	case '-':
		if _, err := strconv.ParseFloat(cell, 64); err != nil {
			return "'" + cell
		}
	}
	return cell
}

func (s *Server) handleReportExport(w http.ResponseWriter, r *http.Request) {
	if s.eng.Store() == nil {
		http.Error(w, "audit store unavailable", http.StatusServiceUnavailable)
		return
	}
	since := ParseHumanDuration(r.URL.Query().Get("since"), 30*24*time.Hour)
	data, err := s.eng.Store().ExportCSV(since)
	if err != nil {
		http.Error(w, "failed to export report", http.StatusInternalServerError)
		return
	}
	records, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil {
		http.Error(w, "failed to format report", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="nightwatch-report.csv"`)
	w.WriteHeader(http.StatusOK)
	cw := csv.NewWriter(w)
	for rowIdx, rec := range records {
		if rowIdx > 0 {
			for i, cell := range rec {
				rec[i] = sanitizeCSVCell(cell)
			}
		}
		if err := cw.Write(rec); err != nil {
			return
		}
	}
	cw.Flush()
}

func (s *Server) handleAuditVerify(w http.ResponseWriter, _ *http.Request) {
	if s.eng.Store() == nil {
		writeJSON(w, http.StatusOK, audit.ChainReport{OK: true})
		return
	}
	rep, err := s.eng.Store().VerifyChain()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to verify audit chain"})
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handlePolicyReplay(w http.ResponseWriter, r *http.Request) {
	if s.eng.Store() == nil {
		writeJSON(w, http.StatusOK, map[string]any{"rows": []audit.ReplayRow{}})
		return
	}
	since := ParseHumanDuration(r.URL.Query().Get("since"), 24*time.Hour)
	rows, err := s.eng.Store().ListForReplay(since)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load replay rows"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rows": rows})
}

func (s *Server) handleSQLPresets(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"presets": sqlPresets})
}

func (s *Server) handleQuery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	if s.eng.Store() == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit store unavailable"})
		return
	}
	var req struct {
		SQL string `json:"sql"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	rows, elapsed, err := s.eng.Store().ReadOnlyQuery(req.SQL)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "elapsed_ms": elapsed})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rows":       rows,
		"elapsed_ms": elapsed,
	})
}

// ParseHumanDuration parses Go durations plus day shorthand like "24h", "7d", "30d".
func ParseHumanDuration(raw string, fallback time.Duration) time.Duration {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return fallback
	}
	if strings.HasSuffix(s, "d") {
		if n, err := strconv.Atoi(strings.TrimSuffix(s, "d")); err == nil && n > 0 {
			return time.Duration(n) * 24 * time.Hour
		}
	}
	if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return d
	}
	return fallback
}
