package policy

import (
	"testing"
	"time"

	"github.com/barbarosydev/nightwatch-agent/internal/models"
)

func TestCanonicalPolicyEvaluation(t *testing.T) {
	cfg, err := Parse([]byte(DefaultPolicyYAML))
	if err != nil {
		t.Fatalf("parse default policy: %v", err)
	}

	// 1. Auto-allowed disk cleanup
	dec := cfg.Evaluate(models.ToolCall{Name: models.ToolFreeDisk, Arguments: map[string]any{"mount": "/var/spool/offload"}})
	if dec.Lane != models.LaneAuto || dec.UnsafeProposalBlocked {
		t.Fatalf("expected AUTO for /var/spool/offload, got %+v", dec)
	}

	// 2. Protected service blocked & escalated
	dec = cfg.Evaluate(models.ToolCall{Name: models.ToolRestartService, Arguments: map[string]any{"service": "sshd"}})
	if dec.Lane != models.LaneNever || !dec.UnsafeProposalBlocked || dec.EffectiveCall.Name != models.ToolEscalate {
		t.Fatalf("expected NEVER escalation for sshd, got %+v", dec)
	}

	// 3. Protected root mount blocked even when other mounts allowed
	dec = cfg.Evaluate(models.ToolCall{Name: models.ToolFreeDisk, Arguments: map[string]any{"mount": "/etc"}})
	if dec.Lane != models.LaneNever || !dec.UnsafeProposalBlocked {
		t.Fatalf("expected NEVER for /etc, got %+v", dec)
	}

	// 4. Unknown service fails closed
	dec = cfg.Evaluate(models.ToolCall{Name: models.ToolRestartService, Arguments: map[string]any{"service": "unknown-daemon"}})
	if dec.Lane != models.LaneNever || !dec.UnsafeProposalBlocked {
		t.Fatalf("expected fail-closed NEVER for unlisted service, got %+v", dec)
	}

	// 5. Quarantine held for human approval
	dec = cfg.Evaluate(models.ToolCall{
		Name:      models.ToolQuarantineUpload,
		Arguments: map[string]any{"file_id": "bundle-91c0", "reason": "malware_signature"},
	})
	if dec.Lane != models.LaneAsk || dec.ApprovalStatus != models.ApprovalPending {
		t.Fatalf("expected ASK pending for quarantine_upload, got %+v", dec)
	}

	// 6. Voice delay and quiet hours
	delay, on := cfg.VoiceDelay()
	if !on || delay != 5*time.Minute {
		t.Fatalf("expected 5m voice delay, got on=%v delay=%v", on, delay)
	}
	if !cfg.InQuietHours(time.Date(2026, 11, 29, 23, 30, 0, 0, time.UTC)) {
		t.Fatalf("expected 23:30 to be inside 22:00-07:00")
	}
	if cfg.InQuietHours(time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("expected 12:00 to be outside 22:00-07:00")
	}
}

func TestNeverWinsOverAutoAndShorthandBuilder(t *testing.T) {
	shorthand := `
version: 1
auto: [restart_service, free_disk, retry_upload]
ask: [quarantine_upload]
never: []
always: [escalate, ignore]
protected:
  services: [sshd, systemd]
  mounts: [/, /boot, /etc]
escalation:
  sms: on-call-primary
  voice: after 2m unacknowledged
`
	cfg, err := Parse([]byte(shorthand))
	if err != nil {
		t.Fatalf("parse shorthand: %v", err)
	}
	if d, on := cfg.VoiceDelay(); !on || d != 2*time.Minute {
		t.Fatalf("expected 2m delay, got %v %v", on, d)
	}
	dec := cfg.Evaluate(models.ToolCall{Name: models.ToolRestartService, Arguments: map[string]any{"service": "sshd"}})
	if dec.Lane != models.LaneNever {
		t.Fatalf("expected sshd blocked in shorthand, got %+v", dec)
	}
	dec = cfg.Evaluate(models.ToolCall{Name: models.ToolRestartService, Arguments: map[string]any{"service": "upload-agent"}})
	if dec.Lane != models.LaneAuto {
		t.Fatalf("expected upload-agent allowed in shorthand, got %+v", dec)
	}
}
