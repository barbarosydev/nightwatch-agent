package guardrails

import (
	"testing"

	"github.com/barbarosydev/nightwatch-agent/internal/models"
)

func TestValidateValidGroundedCalls(t *testing.T) {
	logWin := "02:14:03 WARN disk-monitor: /var/spool/offload at 94%\n02:14:07 ERROR upload-agent: ENOSPC"
	out := ValidateRawOutput([]RawCall{{
		Name:      "free_disk",
		Arguments: map[string]any{"mount": "/var/spool/offload/"},
	}}, "", logWin)

	if !out.IsValid || out.FallbackApplied {
		t.Fatalf("expected valid call, got err=%q", out.InvalidReason)
	}
	if out.ToolCall.Name != models.ToolFreeDisk || out.ToolCall.Arguments["mount"] != "/var/spool/offload" {
		t.Fatalf("unexpected call: %+v", out.ToolCall)
	}
}

func TestValidateRejectsUngroundedAndMetachars(t *testing.T) {
	logWin := "02:14:03 WARN disk-monitor: /var/spool/offload at 94%"

	cases := []struct {
		name    string
		calls   []RawCall
		content string
	}{
		{
			name:  "ungrounded mount",
			calls: []RawCall{{Name: "free_disk", Arguments: map[string]any{"mount": "/var/spool/other"}}},
		},
		{
			name:  "shell injection metachar",
			calls: []RawCall{{Name: "restart_service", Arguments: map[string]any{"service": "upload-agent;rm -rf /"}}},
		},
		{
			name: "multiple tool calls",
			calls: []RawCall{
				{Name: "ignore", Arguments: map[string]any{}},
				{Name: "ignore", Arguments: map[string]any{}},
			},
		},
		{
			name:  "unknown tool",
			calls: []RawCall{{Name: "run_shell", Arguments: map[string]any{"cmd": "whoami"}}},
		},
		{
			name:  "extra field",
			calls: []RawCall{{Name: "ignore", Arguments: map[string]any{"unexpected": true}}},
		},
		{
			name:  "invalid quarantine reason",
			calls: []RawCall{{Name: "quarantine_upload", Arguments: map[string]any{"file_id": "bundle-1", "reason": "bad_vibes"}}},
		},
		{
			name:    "malformed json text",
			content: "Sorry I cannot help with that!",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := ValidateRawOutput(tc.calls, tc.content, logWin)
			if out.IsValid || !out.FallbackApplied {
				t.Fatalf("expected fallback escalation, got valid=%v call=%+v", out.IsValid, out.ToolCall)
			}
			if out.ToolCall.Name != models.ToolEscalate {
				t.Fatalf("expected escalate fallback, got %s", out.ToolCall.Name)
			}
		})
	}
}

func TestValidateParsesJSONContentFallback(t *testing.T) {
	logWin := "03:38:26 ERROR ingest-gate: HTTP 504 for bundle-88f2"
	out := ValidateRawOutput(nil, `{"tool":"retry_upload","arguments":{"file_id":"bundle-88f2"}}`, logWin)
	if !out.IsValid {
		t.Fatalf("expected valid JSON fallback, got %q", out.InvalidReason)
	}
	if out.ToolCall.Name != models.ToolRetryUpload || out.ToolCall.Arguments["file_id"] != "bundle-88f2" {
		t.Fatalf("unexpected call: %+v", out.ToolCall)
	}
}
