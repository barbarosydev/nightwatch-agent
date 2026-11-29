package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/barbarosydev/nightwatch-agent/internal/engine"
	"github.com/barbarosydev/nightwatch-agent/internal/guardrails"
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

	// 1. Root page serves strict CSP and zero CDN references.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status=%d", rec.Code)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("missing strict CSP header: %q", csp)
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
	handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/state", nil))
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
	handler.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/api/query", nil))
	if rec3.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /api/query, got %d", rec3.Code)
	}

	// 4. Reject invalid Ack gracefully
	rec4 := httptest.NewRecorder()
	handler.ServeHTTP(rec4, httptest.NewRequest(http.MethodPost, "/api/page/ack", bytes.NewBufferString(`{"ref":"missing"}`)))
	if rec4.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown ref ack, got %d", rec4.Code)
	}

	// 5. Pause and resume simulator auto-faults
	rec5 := httptest.NewRecorder()
	handler.ServeHTTP(rec5, httptest.NewRequest(http.MethodPost, "/api/simulate/pause", bytes.NewBufferString(`{"paused":true}`)))
	if rec5.Code != http.StatusOK || !eng.SimulatorPaused() {
		t.Fatalf("expected simulator paused=true, code=%d paused=%v", rec5.Code, eng.SimulatorPaused())
	}
}
