package vonage

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/barbarosydev/nightwatch-agent/internal/models"
	"github.com/barbarosydev/nightwatch-agent/internal/policy"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func makeResp(status int, v any) *http.Response {
	b, _ := json.Marshal(v)
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(b)),
	}
}

func generateTestRSAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
}

func TestPreviewTemplatesAreZeroPIIAndGSM7(t *testing.T) {
	previews := PreviewTemplates("bay-04")
	if len(previews) != 4 {
		t.Fatalf("expected 4 preview templates, got %d", len(previews))
	}
	for _, p := range previews {
		if err := GuardPageText(p.Text); err != nil {
			t.Errorf("template %s failed privacy guard: %v (%q)", p.Kind, err, p.Text)
		}
		if len(p.Text) > MaxPageChars {
			t.Errorf("template %s exceeds %d chars: %d", p.Kind, MaxPageChars, len(p.Text))
		}
	}
}

func TestVerifyAndVoiceAPICalls(t *testing.T) {
	var seenVoiceAuth string
	var seenVerifyNext, seenVerifyCancel bool

	rt := rtFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v2/verify":
			return makeResp(http.StatusAccepted, map[string]string{"request_id": "req-123"}), nil
		case r.Method == http.MethodPost && r.URL.Path == "/v2/verify/req-123/next_workflow":
			seenVerifyNext = true
			return makeResp(http.StatusOK, map[string]string{}), nil
		case r.Method == http.MethodPost && r.URL.Path == "/v2/verify/req-123":
			return makeResp(http.StatusOK, map[string]string{"status": "completed"}), nil
		case r.Method == http.MethodDelete && r.URL.Path == "/v2/verify/req-123":
			seenVerifyCancel = true
			return makeResp(http.StatusNoContent, map[string]string{}), nil
		case r.Method == http.MethodPost && r.URL.Path == "/v1/calls":
			seenVoiceAuth = r.Header.Get("Authorization")
			return makeResp(http.StatusCreated, map[string]string{"uuid": "call-uuid-99"}), nil
		case r.Method == http.MethodPost && r.URL.Path == "/sms/json":
			return makeResp(http.StatusOK, map[string]any{
				"messages": []map[string]string{{"status": "0", "message-id": "sms-1"}},
			}), nil
		default:
			return makeResp(http.StatusNotFound, map[string]string{}), nil
		}
	})

	settings := &Settings{
		APIKey:         "key123",
		APISecret:      "sec456",
		OncallNumber:   "4915100000000",
		Brand:          "Nightwatch",
		SMSFrom:        "Nightwatch",
		ChannelTimeout: 60,
		ApplicationID:  "app-uuid-1",
		PrivateKeyPEM:  generateTestRSAPEM(t),
		VoiceFrom:      "4915199999999",
	}
	client := NewClient(settings, rt)
	ctx := context.Background()

	reqID, err := client.Start(ctx, settings.OncallNumber, "inc-1", false)
	if err != nil || reqID != "req-123" {
		t.Fatalf("verify start: %v %q", err, reqID)
	}
	if err := client.NextWorkflow(ctx, reqID); err != nil || !seenVerifyNext {
		t.Fatalf("next workflow: %v", err)
	}
	outcome, err := client.Check(ctx, reqID, "482917")
	if err != nil || outcome != VerifyApproved {
		t.Fatalf("verify check: %v %v", err, outcome)
	}
	if err := client.Cancel(ctx, reqID); err != nil || !seenVerifyCancel {
		t.Fatalf("verify cancel: %v", err)
	}

	callID, mode, err := client.Call(ctx, settings.OncallNumber, "Nightwatch BLOCK (bay-04)", "msg-1")
	if err != nil || mode != "voice_api" || callID != "call-uuid-99" {
		t.Fatalf("voice API call: id=%q mode=%q err=%v", callID, mode, err)
	}
	if !strings.HasPrefix(seenVoiceAuth, "Bearer ") || strings.Count(seenVoiceAuth, ".") != 2 {
		t.Fatalf("expected RS256 Bearer JWT header, got %q", seenVoiceAuth)
	}

	// Fallback to Verify v2 voice-only when Voice API creds are unset.
	settingsNoVoice := *settings
	settingsNoVoice.ApplicationID = ""
	fallbackClient := NewClient(&settingsNoVoice, rt)
	fid, fmode, err := fallbackClient.Call(ctx, settings.OncallNumber, "Nightwatch BLOCK", "msg-2")
	if err != nil || fmode != "verify_voice" || fid != "req-123" {
		t.Fatalf("voice fallback: id=%q mode=%q err=%v", fid, fmode, err)
	}
}

type fakeSMS struct {
	mu      sync.Mutex
	sent    []string
	failErr error
}

func (f *fakeSMS) Send(_ context.Context, _, text, _ string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failErr != nil {
		return "", f.failErr
	}
	f.sent = append(f.sent, text)
	return "msg-ok", nil
}

type fakeVoice struct {
	mu    sync.Mutex
	calls []string
}

func (f *fakeVoice) Call(_ context.Context, _, msg, _ string) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, msg)
	return "call-1", "voice_api", nil
}

func TestOutboxRateLimitQuietHoursAndVoiceEscalationAck(t *testing.T) {
	pol, err := policy.Parse([]byte(`
version: 1
auto:
  retry_upload: true
escalation:
  sms: on-call-primary
  voice: after 1s unacknowledged
  quiet_hours: 22:00-07:00
`))
	if err != nil {
		t.Fatalf("parse policy: %v", err)
	}

	sms := &fakeSMS{}
	voice := &fakeVoice{}
	fixedNow := time.Date(2026, 11, 29, 23, 0, 0, 0, time.UTC) // inside quiet hours
	ob := NewOutbox(sms, voice, "4915100000000", nil, func() time.Time { return fixedNow })
	defer ob.StopAllTimers()

	// 1. Low-severity escalation deferred during quiet hours.
	lowMsg, err := ob.Enqueue(models.TriageRecord{
		IncidentID:    "inc-low00001",
		Station:       "bay-04",
		Tool:          models.ToolEscalate,
		Lane:          models.LaneAuto,
		EffectiveArgs: map[string]any{"severity": "low", "component": "ntp", "summary": "minor drift"},
	}, pol)
	if err != nil || lowMsg.Status != "deferred" {
		t.Fatalf("expected deferred during quiet hours, got %+v err=%v", lowMsg, err)
	}

	// 2. BLOCK alert bypasses quiet hours, queues SMS, and arms voice timer; Ack cancels voice.
	blockAck, err := ob.Enqueue(models.TriageRecord{
		IncidentID:   "inc-ack11111",
		Station:      "bay-04",
		ProposedTool: models.ToolRestartService,
		Tool:         models.ToolEscalate,
		Lane:         models.LaneNever,
	}, pol)
	if err != nil || blockAck.Status != "queued" {
		t.Fatalf("expected queued BLOCK page, got %+v err=%v", blockAck, err)
	}
	if _, ok := ob.Ack("ack11111", "cli"); !ok {
		t.Fatalf("expected Ack by 8-char ref to succeed")
	}

	// 3. Unacknowledged BLOCK fires voice call after 1s.
	_, err = ob.Enqueue(models.TriageRecord{
		IncidentID:   "inc-ring2222",
		Station:      "bay-04",
		ProposedTool: models.ToolRestartService,
		Tool:         models.ToolEscalate,
		Lane:         models.LaneNever,
	}, pol)
	if err != nil {
		t.Fatalf("enqueue unacked block: %v", err)
	}

	if sent := ob.Flush(context.Background(), true); sent != 2 {
		t.Fatalf("expected 2 SMS sent, got %d", sent)
	}

	// Wait briefly for the 1s voice escalation timer on inc-ring2222 (inc-ack11111 was cancelled!).
	time.Sleep(1200 * time.Millisecond)
	voice.mu.Lock()
	nCalls := len(voice.calls)
	voice.mu.Unlock()
	if nCalls != 1 {
		t.Fatalf("expected exactly 1 voice call (acked one cancelled), got %d", nCalls)
	}

	// 4. Enforce 6/hr cap: enqueue 5 more HIGH alerts -> 4 queued, 5th suppressed.
	for i := 0; i < 5; i++ {
		m, err := ob.Enqueue(models.TriageRecord{
			IncidentID:    "inc-cap0000" + string(rune('a'+i)),
			Station:       "bay-04",
			Tool:          models.ToolEscalate,
			Lane:          models.LaneAuto,
			EffectiveArgs: map[string]any{"severity": "high", "component": "nvme0n1", "summary": "fault"},
		}, pol)
		if err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
		if i == 4 && m.Status != "suppressed" {
			t.Fatalf("expected 7th page in 1h to be suppressed, got %s", m.Status)
		}
	}
}
