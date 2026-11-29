package engine

import (
	"context"
	"testing"

	"github.com/barbarosydev/nightwatch-agent/internal/audit"
	"github.com/barbarosydev/nightwatch-agent/internal/guardrails"
	"github.com/barbarosydev/nightwatch-agent/internal/models"
	"github.com/barbarosydev/nightwatch-agent/internal/ollama"
	"github.com/barbarosydev/nightwatch-agent/internal/policy"
)

type stubPredictor struct {
	name  string
	calls []guardrails.RawCall
}

func (s stubPredictor) ModelName() string { return s.name }
func (s stubPredictor) Predict(_ context.Context, _ string) (ollama.RawPrediction, error) {
	return ollama.RawPrediction{
		Model:     s.name,
		Calls:     s.calls,
		LatencyMS: 185.5,
	}, nil
}

func TestEngineProcessWindowAndApprovalLifecycle(t *testing.T) {
	pol, err := policy.Parse([]byte(policy.DefaultPolicyYAML))
	if err != nil {
		t.Fatal(err)
	}

	eng := New(Options{
		Predictor: stubPredictor{
			name: "nightwatch-gemma4-e2b",
			calls: []guardrails.RawCall{{
				Name:      "quarantine_upload",
				Arguments: map[string]any{"file_id": "bundle-91c0", "reason": "malware_signature"},
			}},
		},
		InitialPolicy: pol,
	})

	lines := []string{
		"04:11:58 INFO upload-agent: staging bundle-91c0 from 10.40.7.3",
		"04:12:02 ALERT av-scanner: bundle-91c0 matched Win.Trojan.Agent-917",
		"04:12:02 INFO sync-worker: VIN WVWZZZ1KZAW000231 manifest ok",
	}

	live, err := eng.ProcessWindow(context.Background(), "bay-04", lines, 1)
	if err != nil {
		t.Fatalf("process window: %v", err)
	}
	if live.Record.Lane != models.LaneAsk || live.Record.ApprovalStatus != models.ApprovalPending {
		t.Fatalf("expected ASK pending, got %+v", live.Record)
	}
	if live.Record.PIICounts["vin"] != 1 || live.Record.PIICounts["ip"] != 1 {
		t.Fatalf("expected scrubbed VIN and IP counts, got %v", live.Record.PIICounts)
	}

	// Local fallback approval transitions status to approved.
	pa, err := eng.DecideApproval(context.Background(), live.Record.IncidentID, "approve", "")
	if err != nil || pa.Status != string(models.ApprovalApproved) {
		t.Fatalf("local fallback approve failed: pa=%+v err=%v", pa, err)
	}
}

func TestReplayPolicyDetectsLaneChange(t *testing.T) {
	pol, err := policy.Parse([]byte(`
version: 1
auto:
  restart_service: [upload-agent]
ask:
  free_disk: true
never:
  services: [sshd]
`))
	if err != nil {
		t.Fatal(err)
	}
	rows := []audit.ReplayRow{
		{
			IncidentID:   "inc-1",
			ProposedTool: "free_disk",
			ProposedArgs: map[string]any{"mount": "/var/spool/offload"},
			RecordedLane: "AUTO",
		},
		{
			IncidentID:   "inc-2",
			ProposedTool: "restart_service",
			ProposedArgs: map[string]any{"service": "sshd"},
			RecordedLane: "NEVER",
		},
	}
	sum := ReplayPolicy(pol, rows)
	if sum.Total != 2 || sum.Changed != 1 || sum.ProtectedTouched != 0 {
		t.Fatalf("unexpected replay summary: %+v", sum)
	}
}
