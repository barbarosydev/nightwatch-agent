package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/barbarosydev/nightwatch-agent/internal/audit"
	"github.com/barbarosydev/nightwatch-agent/internal/engine"
	"github.com/barbarosydev/nightwatch-agent/internal/guardrails"
	"github.com/barbarosydev/nightwatch-agent/internal/models"
	"github.com/barbarosydev/nightwatch-agent/internal/ollama"
	"github.com/barbarosydev/nightwatch-agent/internal/policy"
	"github.com/barbarosydev/nightwatch-agent/internal/vonage"
)

type stubPred struct{}

func (stubPred) ModelName() string { return "nightwatch-gemma4-e2b" }
func (stubPred) Predict(_ context.Context, _ string) (ollama.RawPrediction, error) {
	return ollama.RawPrediction{
		Model:     "nightwatch-gemma4-e2b",
		Calls:     []guardrails.RawCall{{Name: "free_disk", Arguments: map[string]any{"mount": "/var/spool/offload"}}},
		LatencyMS: 195.0,
	}, nil
}

func newLoopbackReq(method, path string, body *bytes.Buffer) *http.Request {
	var r *http.Request
	if body != nil {
		r = httptest.NewRequest(method, "http://127.0.0.1:8000"+path, body)
	} else {
		r = httptest.NewRequest(method, "http://127.0.0.1:8000"+path, nil)
	}
	r.Host = "127.0.0.1:8000"
	return r
}

func TestServerStrictCSPAndEndpoints(t *testing.T) {
	pol, _ := policy.Parse([]byte(policy.DefaultPolicyYAML))
	ob := vonage.NewOutbox(nil, nil, "", nil, nil)
	defer ob.StopAllTimers()
	eng := engine.New(engine.Options{
		Predictor:     stubPred{},
		InitialPolicy: pol,
		Outbox:        ob,
	})
	srv := New("127.0.0.1:8000", eng)
	handler := srv.Handler()

	// 1. Root page serves strict CSP, companion headers, and zero CDN references.
	rec := httptest.NewRecorder()
	req := newLoopbackReq(http.MethodGet, "/", nil)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status=%d", rec.Code)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("missing strict CSP header: %q", csp)
	}
	if rec.Header().Get("Cross-Origin-Opener-Policy") != "same-origin" {
		t.Fatalf("missing COOP header: %q", rec.Header().Get("Cross-Origin-Opener-Policy"))
	}
	if rec.Header().Get("Cross-Origin-Resource-Policy") != "same-origin" {
		t.Fatalf("missing CORP header: %q", rec.Header().Get("Cross-Origin-Resource-Policy"))
	}
	if strings.Contains(rec.Body.String(), "https://") {
		t.Fatalf("unexpected external URL in offline console HTML")
	}

	// 2. Process one incident and check /api/state
	_, err := eng.ProcessWindow(context.Background(), "bay-04", []string{
		"02:14:03 WARN disk-monitor: /var/spool/offload at 98%",
	}, 0)
	if err != nil {
		t.Fatalf("process window: %v", err)
	}

	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, newLoopbackReq(http.MethodGet, "/api/state", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("GET /api/state status=%d", rec2.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode /api/state: %v", err)
	}
	if payload["model"] != "nightwatch-gemma4-e2b" {
		t.Fatalf("unexpected model in /api/state: %v", payload["model"])
	}

	// 3. Reject non-POST on /api/query
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, newLoopbackReq(http.MethodGet, "/api/query", nil))
	if rec3.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /api/query, got %d", rec3.Code)
	}

	// 4. Reject invalid Ack gracefully
	rec4 := httptest.NewRecorder()
	handler.ServeHTTP(rec4, newLoopbackReq(http.MethodPost, "/api/page/ack", bytes.NewBufferString(`{"ref":"missing"}`)))
	if rec4.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown ref ack, got %d", rec4.Code)
	}

	// 5. Pause and resume simulator auto-faults
	rec5 := httptest.NewRecorder()
	handler.ServeHTTP(rec5, newLoopbackReq(http.MethodPost, "/api/simulate/pause", bytes.NewBufferString(`{"paused":true}`)))
	if rec5.Code != http.StatusOK || !eng.SimulatorPaused() {
		t.Fatalf("expected simulator paused=true, code=%d paused=%v", rec5.Code, eng.SimulatorPaused())
	}
}

func TestServerSecurityMiddlewareAndRateLimit(t *testing.T) {
	pol, _ := policy.Parse([]byte(policy.DefaultPolicyYAML))
	ob := vonage.NewOutbox(nil, nil, "", nil, nil)
	defer ob.StopAllTimers()
	eng := engine.New(engine.Options{
		Predictor:     stubPred{},
		InitialPolicy: pol,
		Outbox:        ob,
	})
	srv := New("127.0.0.1:8000", eng)
	handler := srv.Handler()

	// 1. DNS-rebinding protection: reject non-loopback Host header
	recHost := httptest.NewRecorder()
	badHostReq := httptest.NewRequest(http.MethodGet, "http://evil.example/api/health", nil)
	badHostReq.Host = "evil.example"
	handler.ServeHTTP(recHost, badHostReq)
	if recHost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback Host, got %d", recHost.Code)
	}

	// 2. CSRF protection: reject cross-origin POST
	recOrigin := httptest.NewRecorder()
	badOriginReq := newLoopbackReq(http.MethodPost, "/api/simulate/pause", bytes.NewBufferString(`{"paused":true}`))
	badOriginReq.Header.Set("Origin", "https://evil.example")
	handler.ServeHTTP(recOrigin, badOriginReq)
	if recOrigin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin Origin, got %d", recOrigin.Code)
	}

	// 2b. CSRF protection: reject cross-port loopback Origin (e.g. another local app on :3001)
	recCrossPort := httptest.NewRecorder()
	crossPortReq := newLoopbackReq(http.MethodPost, "/api/outbox/flush", bytes.NewBufferString(`{}`))
	crossPortReq.Header.Set("Origin", "http://127.0.0.1:3001")
	handler.ServeHTTP(recCrossPort, crossPortReq)
	if recCrossPort.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-port loopback Origin, got %d", recCrossPort.Code)
	}

	// 3. CSRF protection: reject cross-site Sec-Fetch-Site POST
	recSFS := httptest.NewRecorder()
	badSFSReq := newLoopbackReq(http.MethodPost, "/api/simulate/pause", bytes.NewBufferString(`{"paused":true}`))
	badSFSReq.Header.Set("Sec-Fetch-Site", "cross-site")
	handler.ServeHTTP(recSFS, badSFSReq)
	if recSFS.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site Sec-Fetch-Site, got %d", recSFS.Code)
	}

	// 4. Allow same-origin loopback Origin
	recSameOrigin := httptest.NewRecorder()
	okOriginReq := newLoopbackReq(http.MethodPost, "/api/simulate/pause", bytes.NewBufferString(`{"paused":false}`))
	okOriginReq.Header.Set("Origin", "http://127.0.0.1:8000")
	okOriginReq.Header.Set("Sec-Fetch-Site", "same-origin")
	handler.ServeHTTP(recSameOrigin, okOriginReq)
	if recSameOrigin.Code != http.StatusOK {
		t.Fatalf("expected 200 for same-origin loopback request, got %d", recSameOrigin.Code)
	}

	// 5. Approval endpoint rate limiting (OTP brute-force defense)
	for i := 0; i < approvalRateLimitMax; i++ {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, newLoopbackReq(http.MethodPost, "/api/approvals/inc-1/decide", bytes.NewBufferString(`{"action":"approve","code":"000000"}`)))
		if rec.Code == http.StatusTooManyRequests {
			t.Fatalf("unexpected 429 on request %d", i+1)
		}
	}
	recLimit := httptest.NewRecorder()
	handler.ServeHTTP(recLimit, newLoopbackReq(http.MethodPost, "/api/approvals/inc-1/decide", bytes.NewBufferString(`{"action":"approve","code":"000000"}`)))
	if recLimit.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after rate limit exceeded, got %d", recLimit.Code)
	}

	// 6. CSV formula neutralization
	if got := sanitizeCSVCell("=CMD|' /C calc'!A0"); got != "'=CMD|' /C calc'!A0" {
		t.Fatalf("expected leading quote on formula cell, got %q", got)
	}
	if got := sanitizeCSVCell("-12.5"); got != "-12.5" {
		t.Fatalf("numeric negative should stay untouched, got %q", got)
	}
	if got := sanitizeCSVCell("-evil"); got != "'-evil" {
		t.Fatalf("non-numeric leading dash should be neutralized, got %q", got)
	}
}

func TestServerSQLPresetsExecuteInClickHouse(t *testing.T) {
	store, err := audit.Open(t.TempDir())
	if err != nil {
		t.Skipf("chDB unavailable in test environment: %v", err)
	}
	defer store.Close()

	rec := &models.TriageRecord{
		IncidentID:      "inc-preset-01",
		Station:         "bay-04",
		Model:           "nightwatch-gemma4-e2b",
		LogSHA256:       "abc123",
		ProposedTool:    models.ToolFreeDisk,
		ProposedArgs:    map[string]any{"mount": "/var/spool/offload"},
		Tool:            models.ToolFreeDisk,
		EffectiveArgs:   map[string]any{"mount": "/var/spool/offload"},
		Lane:            models.LaneAuto,
		LatencyMS:       195.0,
		PIICounts:       map[string]uint32{"vin": 1, "ip": 2},
		ApprovalStatus:  models.ApprovalNotRequired,
		ExecutionStatus: models.ExecSimulated,
	}
	if err := store.RecordTriage(rec); err != nil {
		t.Fatalf("RecordTriage: %v", err)
	}

	for _, preset := range sqlPresets {
		if _, _, err := store.ReadOnlyQuery(preset.SQL); err != nil {
			t.Fatalf("SQL preset %q failed: %v\nSQL: %s", preset.ID, err, preset.SQL)
		}
	}
}
