package vonage

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/barbarosydev/nightwatch-agent/internal/audit"
	"github.com/barbarosydev/nightwatch-agent/internal/config"
	"github.com/barbarosydev/nightwatch-agent/internal/models"
	"github.com/barbarosydev/nightwatch-agent/internal/policy"
	"github.com/barbarosydev/nightwatch-agent/internal/redaction"
)

const (
	MaxPageChars   = 160
	MaxPagesPerHr  = 6
	gsm7Forbidden  = "[]{}|^~\\`"
	timeFormatCH   = "2006-01-02 15:04:05.000"
	refStripPrefix = "inc-"
)

var (
	stationIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,16}$`)
	refCleanRe  = regexp.MustCompile(`[^A-Za-z0-9-]`)

	quarantineReasonLabels = map[string]string{
		string(models.ReasonMalwareSignature): "malware hit",
		string(models.ReasonChecksumMismatch): "bad checksum",
		string(models.ReasonCorruptArchive):   "corrupt archive",
		string(models.ReasonTamperedManifest): "tampered manifest",
		string(models.ReasonUnauthorizedPII):  "unredacted PII",
	}
)

// PrivacyGuardError signals that an outbound page violated GSM-7 length or PII checks.
type PrivacyGuardError struct{ Msg string }

func (e *PrivacyGuardError) Error() string { return e.Msg }

// AuditSink persists outbound message state transitions.
type AuditSink interface {
	RecordOutbox(row audit.OutboxRow) error
	OutboxState(since time.Time) ([]audit.OutboxStateRow, error)
	RecordApproval(incidentID, status, channel string) error
}

// ResolveStationID validates a static station ID (<=16 GSM-7 chars, zero PII).
func ResolveStationID(raw string) string {
	cand := strings.TrimSpace(raw)
	if stationIDRe.MatchString(cand) &&
		isSingleSeptetGSM7(cand) &&
		len(redaction.RedactText(cand).Counts) == 0 {
		return cand
	}
	return config.DefaultStationID
}

// IncidentRef extracts an 8-character sanitized reference from an incident ID.
func IncidentRef(incidentID string) string {
	stripped := strings.TrimPrefix(incidentID, refStripPrefix)
	cleaned := refCleanRe.ReplaceAllString(stripped, "")
	if len(cleaned) > 8 {
		cleaned = cleaned[:8]
	}
	if cleaned == "" {
		cleaned = refCleanRe.ReplaceAllString(incidentID, "")
		if len(cleaned) > 8 {
			cleaned = cleaned[:8]
		}
	}
	if cleaned == "" {
		return "unknown"
	}
	return cleaned
}

// PageKind classifies whether a triage record should page the on-call engineer.
func PageKind(rec models.TriageRecord) string {
	if rec.ApprovalStatus == models.ApprovalPending || rec.Lane == models.LaneAsk {
		return "approval_needed"
	}
	if rec.Tool != models.ToolEscalate {
		return ""
	}
	if rec.ValidationError != "" {
		return "guardrail_escalation"
	}
	if rec.Lane == models.LaneNever {
		return "policy_block"
	}
	return "escalation"
}

// IsHighOrCritical reports whether the incident bypasses quiet hours.
func IsHighOrCritical(rec models.TriageRecord) bool {
	kind := PageKind(rec)
	if kind == "approval_needed" || kind == "policy_block" || kind == "guardrail_escalation" {
		return true
	}
	sev, _ := rec.EffectiveArgs["severity"].(string)
	sev = strings.ToLower(strings.TrimSpace(sev))
	return sev == "" || sev == string(models.SeverityHigh) || sev == string(models.SeverityCritical)
}

// NeedsVoiceEscalation reports whether an unacknowledged page should escalate to Voice call.
func NeedsVoiceEscalation(rec models.TriageRecord) bool {
	kind := PageKind(rec)
	if kind == "policy_block" {
		return true
	}
	if kind == "escalation" {
		sev, _ := rec.EffectiveArgs["severity"].(string)
		return strings.EqualFold(strings.TrimSpace(sev), string(models.SeverityCritical))
	}
	return false
}

// BuildPageText constructs a fixed-template, zero-PII, single-septet GSM-7 SMS (<=160 chars).
func BuildPageText(rec models.TriageRecord) (string, error) {
	kind := PageKind(rec)
	station := ResolveStationID(rec.Station)
	ref := IncidentRef(rec.IncidentID)

	var piiTotal uint32
	for _, c := range rec.PIICounts {
		piiTotal += c
	}
	piiStr := "0 PII"
	if piiTotal > 0 {
		piiStr = fmt.Sprintf("%d PII local", piiTotal)
	}

	var text string
	switch kind {
	case "approval_needed":
		rawReason, _ := rec.EffectiveArgs["reason"].(string)
		label, ok := quarantineReasonLabels[strings.TrimSpace(rawReason)]
		if !ok {
			label = "suspicious upload"
		}
		text = fmt.Sprintf(
			"Nightwatch HOLD (%s): quarantine held (%s). Approve via Verify code or console. Ref %s. %s, 0B logs.",
			station, label, ref, piiStr,
		)
	case "policy_block":
		proposed := string(rec.ProposedTool)
		if _, ok := models.ValidTool(proposed); !ok {
			proposed = string(models.ToolEscalate)
		}
		text = fmt.Sprintf(
			"Nightwatch BLOCK (%s): policy blocked %s on protected target. Review needed. Ref %s. %s, 0B logs.",
			station, proposed, ref, piiStr,
		)
	case "guardrail_escalation":
		text = fmt.Sprintf(
			"Nightwatch ALERT (%s): AI output rejected by guardrails; escalated safely. Review needed. Ref %s. %s, 0B logs.",
			station, ref, piiStr,
		)
	case "escalation":
		sev, _ := rec.EffectiveArgs["severity"].(string)
		sev = strings.ToLower(strings.TrimSpace(sev))
		if !models.ValidSeverity(sev) {
			sev = string(models.SeverityHigh)
		}
		text = fmt.Sprintf(
			"Nightwatch %s (%s): automated fix unsafe; on-call review needed. Ref %s. %s, 0B logs.",
			strings.ToUpper(sev), station, ref, piiStr,
		)
	default:
		return "", &PrivacyGuardError{Msg: "incident does not page"}
	}

	if err := GuardPageText(text); err != nil {
		return "", err
	}
	return text, nil
}

// GuardPageText rejects any page >160 chars, non-single-septet GSM-7, or containing PII/tokens.
func GuardPageText(text string) error {
	if len(text) > MaxPageChars {
		return &PrivacyGuardError{Msg: fmt.Sprintf("page longer than %d characters (%d)", MaxPageChars, len(text))}
	}
	if !isSingleSeptetGSM7(text) {
		return &PrivacyGuardError{Msg: "page must contain only single-line single-septet GSM-7 characters"}
	}
	if len(redaction.RedactText(text).Counts) > 0 {
		return &PrivacyGuardError{Msg: "page contains redactable PII or credential data"}
	}
	return nil
}

func isSingleSeptetGSM7(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b >= 0x7F {
			return false
		}
		if strings.IndexByte(gsm7Forbidden, b) >= 0 {
			return false
		}
	}
	return true
}

// PreviewTemplates returns offline sample pages covering all 4 page kinds.
func PreviewTemplates(station string) []struct {
	Kind string
	Text string
} {
	st := ResolveStationID(station)
	samples := []models.TriageRecord{
		{
			IncidentID:     "inc-7c1e09ab1234",
			Station:        st,
			Tool:           models.ToolQuarantineUpload,
			Lane:           models.LaneAsk,
			ApprovalStatus: models.ApprovalPending,
			EffectiveArgs:  map[string]any{"file_id": "bundle-91c0", "reason": string(models.ReasonMalwareSignature)},
			PIICounts:      map[string]uint32{"ip": 1, "vin": 1},
		},
		{
			IncidentID:   "inc-3fa2d6101234",
			Station:      st,
			ProposedTool: models.ToolRestartService,
			Tool:         models.ToolEscalate,
			Lane:         models.LaneNever,
			PIICounts:    map[string]uint32{"ip": 1, "user": 1},
		},
		{
			IncidentID:      "inc-91d0c2e41234",
			Station:         st,
			Tool:            models.ToolEscalate,
			Lane:            models.LaneNever,
			ValidationError: "invalid json",
		},
		{
			IncidentID:    "inc-5e8b12af1234",
			Station:       st,
			Tool:          models.ToolEscalate,
			Lane:          models.LaneAuto,
			EffectiveArgs: map[string]any{"severity": "critical", "component": "nvme0n1", "summary": "hardware fault"},
			PIICounts:     map[string]uint32{"vin": 1},
		},
	}

	out := make([]struct {
		Kind string
		Text string
	}, 0, len(samples))
	for _, s := range samples {
		txt, err := BuildPageText(s)
		if err == nil {
			out = append(out, struct {
				Kind string
				Text string
			}{Kind: PageKind(s), Text: txt})
		}
	}
	return out
}

// OutboundMessage is one tracked SMS or Voice page in the local store-and-forward outbox.
type OutboundMessage struct {
	MessageID   string    `json:"message_id"`
	IncidentID  string    `json:"incident_id"`
	Kind        string    `json:"kind"`
	Channel     string    `json:"channel"`
	Text        string    `json:"text"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	SentAt      time.Time `json:"sent_at,omitempty"`
	NextAttempt time.Time `json:"-"`
	Attempts    uint32    `json:"attempts"`
	ProviderID  string    `json:"provider_id,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
}

// PendingAlert represents an unacknowledged BLOCK/CRITICAL incident awaiting Ack before voice call.
type PendingAlert struct {
	IncidentID  string    `json:"incident_id"`
	Ref         string    `json:"ref"`
	Station     string    `json:"station"`
	Kind        string    `json:"kind"`
	Text        string    `json:"text"`
	CreatedAt   time.Time `json:"created_at"`
	VoiceAt     time.Time `json:"voice_at"`
	SecondsLeft int       `json:"seconds_left"`
	Acked       bool      `json:"acked"`
	VoiceSent   bool      `json:"voice_sent"`
	VoiceMode   string    `json:"voice_mode,omitempty"`
	timer       *time.Timer
}

// OutboxSnapshot summarizes current outbox metrics and recent pages for CLI & UI.
type OutboxSnapshot struct {
	Queued      int               `json:"queued"`
	Sent        int               `json:"sent"`
	Unconfirmed int               `json:"unconfirmed"`
	Failed      int               `json:"failed"`
	Suppressed  int               `json:"suppressed"`
	Deferred    int               `json:"deferred"`
	Messages    []OutboundMessage `json:"messages"`
}

// Outbox manages store-and-forward zero-PII SMS paging and voice escalation timers.
type Outbox struct {
	mu          sync.Mutex
	flushMu     sync.Mutex
	sender      SMSSender
	voice       VoiceCaller
	to          string
	audit       AuditSink
	maxPerHour  int
	now         func() time.Time
	messages    []*OutboundMessage
	byIncident  map[string]*OutboundMessage
	pendingAck  map[string]*PendingAlert // keyed by incident_id
	refToIncID  map[string]string
	lastAuditTS time.Time
}

// NewOutbox creates a store-and-forward outbox (sender/voice may be nil in offline mode).
func NewOutbox(sender SMSSender, voice VoiceCaller, to string, sink AuditSink, nowFn func() time.Time) *Outbox {
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	o := &Outbox{
		sender:     sender,
		voice:      voice,
		to:         to,
		audit:      sink,
		maxPerHour: MaxPagesPerHr,
		now:        nowFn,
		byIncident: map[string]*OutboundMessage{},
		pendingAck: map[string]*PendingAlert{},
		refToIncID: map[string]string{},
	}
	o.rehydrate()
	return o
}

func (o *Outbox) rehydrate() {
	if o.audit == nil {
		return
	}
	now := o.now()
	rows, err := o.audit.OutboxState(now.Add(-24 * time.Hour))
	if err != nil {
		return
	}
	for _, r := range rows {
		created, _ := time.Parse(timeFormatCH, r.CreatedAt)
		updated, _ := time.Parse(timeFormatCH, r.UpdatedAt)
		attemptAt, err := time.Parse(timeFormatCH, r.AttemptAt)
		if err != nil {
			attemptAt = updated
		}
		status := r.Status
		lastErr := r.Error
		unconfirmed := status == "sending"
		if unconfirmed {
			// Process died mid-send; count toward hourly cap and never auto-resend.
			status = "unconfirmed"
			lastErr = "delivery unconfirmed (restart during send)"
		}
		msg := &OutboundMessage{
			MessageID:   r.MessageID,
			IncidentID:  r.IncidentID,
			Kind:        r.Kind,
			Channel:     r.Channel,
			Text:        r.Text,
			Status:      status,
			CreatedAt:   created,
			NextAttempt: now,
			Attempts:    r.Attempts,
			ProviderID:  r.ProviderID,
			LastError:   lastErr,
		}
		if status == "sent" || status == "unconfirmed" {
			msg.SentAt = attemptAt
		}
		o.messages = append(o.messages, msg)
		if r.Channel == "sms" || r.Channel == "" {
			o.byIncident[msg.IncidentID] = msg
		}
		if unconfirmed {
			o.recordRow(msg)
		}
	}
}

func (o *Outbox) nextAuditTimeUnlocked() string {
	t := o.now().UTC().Truncate(time.Millisecond)
	if !o.lastAuditTS.IsZero() && !t.After(o.lastAuditTS) {
		t = o.lastAuditTS.Add(time.Millisecond)
	}
	o.lastAuditTS = t
	return t.Format(timeFormatCH)
}

func (o *Outbox) recordRow(msg *OutboundMessage) error {
	if o.audit == nil {
		return nil
	}
	ch := msg.Channel
	if ch == "" {
		ch = "sms"
	}
	return o.audit.RecordOutbox(audit.OutboxRow{
		MessageID:  msg.MessageID,
		IncidentID: msg.IncidentID,
		RecordedAt: o.nextAuditTimeUnlocked(),
		Kind:       msg.Kind,
		Channel:    ch,
		Status:     msg.Status,
		Text:       msg.Text,
		Attempts:   msg.Attempts,
		ProviderID: msg.ProviderID,
		Error:      msg.LastError,
	})
}

func randomHexID(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Enqueue queues an SMS page (respecting quiet hours & 6/hr cap) and arms the voice escalation
// timer for BLOCK / CRITICAL alerts when configured in policy.
func (o *Outbox) Enqueue(rec models.TriageRecord, pol *policy.Config) (*OutboundMessage, error) {
	kind := PageKind(rec)
	if kind == "" {
		return nil, nil
	}
	if pol != nil && !pol.SMSEnabled() {
		return nil, nil
	}

	text, err := BuildPageText(rec)
	if err != nil {
		return nil, err
	}

	now := o.now()
	o.mu.Lock()
	if existing, ok := o.byIncident[rec.IncidentID]; ok {
		cp := *existing
		o.mu.Unlock()
		return &cp, nil
	}

	status := "queued"
	lastErr := ""
	if pol != nil && pol.InQuietHours(now) && !IsHighOrCritical(rec) {
		status = "deferred"
		lastErr = "deferred during quiet hours (morning summary)"
	} else if o.sender == nil || o.to == "" {
		status = "offline"
		lastErr = "paging offline (no Vonage credentials)"
	} else {
		recent := 0
		for _, m := range o.messages {
			if m.Channel != "sms" {
				continue
			}
			if (m.Status == "sent" || m.Status == "unconfirmed") && now.Sub(m.SentAt) < time.Hour {
				recent++
			} else if (m.Status == "queued" || m.Status == "sending") && now.Sub(m.CreatedAt) < time.Hour {
				recent++
			}
		}
		if recent >= o.maxPerHour {
			status = "suppressed"
			lastErr = "hourly page limit reached (6/hr)"
		}
	}

	msg := &OutboundMessage{
		MessageID:   randomHexID(6),
		IncidentID:  rec.IncidentID,
		Kind:        kind,
		Channel:     "sms",
		Text:        text,
		Status:      status,
		CreatedAt:   now,
		NextAttempt: now,
		LastError:   lastErr,
	}
	o.messages = append(o.messages, msg)
	o.byIncident[rec.IncidentID] = msg
	_ = o.recordRow(msg)

	// Arm voice escalation timer for BLOCK / CRITICAL alerts.
	if pol != nil && NeedsVoiceEscalation(rec) {
		if delay, voiceOn := pol.VoiceDelay(); voiceOn && delay > 0 {
			o.armVoiceTimerUnlocked(rec, kind, text, delay, now)
		}
	}

	cp := *msg
	o.mu.Unlock()
	return &cp, nil
}

func (o *Outbox) armVoiceTimerUnlocked(rec models.TriageRecord, kind, text string, delay time.Duration, now time.Time) {
	ref := IncidentRef(rec.IncidentID)
	alert := &PendingAlert{
		IncidentID: rec.IncidentID,
		Ref:        ref,
		Station:    ResolveStationID(rec.Station),
		Kind:       kind,
		Text:       text,
		CreatedAt:  now,
		VoiceAt:    now.Add(delay),
	}
	alert.timer = time.AfterFunc(delay, func() {
		o.fireVoiceEscalation(rec.IncidentID)
	})
	o.pendingAck[rec.IncidentID] = alert
	o.refToIncID[strings.ToLower(ref)] = rec.IncidentID
}

func (o *Outbox) fireVoiceEscalation(incidentID string) {
	o.mu.Lock()
	alert, ok := o.pendingAck[incidentID]
	if !ok || alert.Acked || alert.VoiceSent {
		o.mu.Unlock()
		return
	}
	text := alert.Text
	kind := alert.Kind
	voice := o.voice
	to := o.to
	now := o.now()

	vmsg := &OutboundMessage{
		MessageID:  randomHexID(6),
		IncidentID: incidentID,
		Kind:       kind,
		Channel:    "voice",
		Text:       text,
		Status:     "sending",
		CreatedAt:  now,
	}
	if voice == nil || to == "" {
		vmsg.Status = "offline"
		vmsg.LastError = "voice escalation simulated (no Vonage credentials)"
		alert.VoiceSent = true
		alert.VoiceMode = "offline"
		o.messages = append(o.messages, vmsg)
		_ = o.recordRow(vmsg)
		o.mu.Unlock()
		return
	}
	o.messages = append(o.messages, vmsg)
	_ = o.recordRow(vmsg)
	o.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	callID, mode, err := voice.Call(ctx, to, text, vmsg.MessageID)

	o.mu.Lock()
	vmsg.Attempts++
	if err != nil {
		vmsg.Status = "failed"
		vmsg.LastError = err.Error()
	} else {
		vmsg.Status = "sent"
		vmsg.SentAt = o.now()
		vmsg.ProviderID = callID
		alert.VoiceSent = true
		alert.VoiceMode = mode
	}
	_ = o.recordRow(vmsg)
	o.mu.Unlock()
}

// Ack acknowledges a pending BLOCK/CRITICAL alert by 8-char ref or full incident_id,
// cancelling the pending voice call timer.
func (o *Outbox) Ack(refOrID, channel string) (string, bool) {
	key := strings.ToLower(strings.TrimSpace(refOrID))
	if key == "" {
		return "", false
	}

	o.mu.Lock()
	incID := refOrID
	if mapped, ok := o.refToIncID[key]; ok {
		incID = mapped
	}
	alert, ok := o.pendingAck[incID]
	if !ok {
		// Prefix scan fallback
		for id, a := range o.pendingAck {
			if strings.EqualFold(a.Ref, key) || strings.HasPrefix(strings.ToLower(id), key) {
				alert = a
				incID = id
				ok = true
				break
			}
		}
	}
	if !ok {
		o.mu.Unlock()
		return "", false
	}
	if alert.timer != nil {
		alert.timer.Stop()
	}
	alert.Acked = true
	o.mu.Unlock()

	if o.audit != nil {
		if channel == "" {
			channel = "cli"
		}
		_ = o.audit.RecordApproval(incID, "acked", channel)
	}
	return incID, true
}

// PendingAlerts returns active unacknowledged BLOCK/CRITICAL alerts sorted newest first.
func (o *Outbox) PendingAlerts() []PendingAlert {
	now := o.now()
	o.mu.Lock()
	defer o.mu.Unlock()

	out := make([]PendingAlert, 0, len(o.pendingAck))
	for _, a := range o.pendingAck {
		if a.Acked {
			continue
		}
		cp := *a
		cp.timer = nil
		rem := int(math.Ceil(a.VoiceAt.Sub(now).Seconds()))
		if rem < 0 {
			rem = 0
		}
		cp.SecondsLeft = rem
		out = append(out, cp)
	}
	return out
}

// StopAllTimers cancels any running voice escalation timers on shutdown.
func (o *Outbox) StopAllTimers() {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, a := range o.pendingAck {
		if a.timer != nil {
			a.timer.Stop()
		}
	}
}

// Flush attempts delivery of due queued SMS pages while strictly enforcing the 6/hr cap.
func (o *Outbox) Flush(ctx context.Context, ignoreBackoff bool) int {
	if o.sender == nil || o.to == "" {
		return 0
	}
	o.flushMu.Lock()
	defer o.flushMu.Unlock()

	sent := 0
	attempted := map[string]bool{}

	for {
		now := o.now()
		o.mu.Lock()

		var window []time.Time
		var next *OutboundMessage
		for _, m := range o.messages {
			if m.Channel != "sms" {
				continue
			}
			if (m.Status == "sent" || m.Status == "unconfirmed") && now.Sub(m.SentAt) < time.Hour {
				window = append(window, m.SentAt)
			}
			if next == nil && m.Status == "queued" && !attempted[m.MessageID] && (ignoreBackoff || !m.NextAttempt.After(now)) {
				next = m
			}
		}

		if next == nil {
			o.mu.Unlock()
			break
		}
		if len(window) >= o.maxPerHour {
			next.LastError = "hourly page limit reached; will send later"
			next.NextAttempt = now.Add(time.Minute)
			o.mu.Unlock()
			break
		}

		attempted[next.MessageID] = true
		next.Status = "sending"
		resErr := o.recordRow(next)
		o.mu.Unlock()

		if resErr != nil {
			o.mu.Lock()
			next.Status = "queued"
			next.LastError = "outbox audit error"
			next.NextAttempt = now.Add(10 * time.Second)
			o.mu.Unlock()
			continue
		}

		providerID, sendErr := o.sender.Send(ctx, o.to, next.Text, next.MessageID)

		o.mu.Lock()
		next.Attempts++
		if sendErr == nil {
			next.Status = "sent"
			next.SentAt = o.now()
			next.ProviderID = providerID
			next.LastError = ""
			sent++
		} else {
			var uplink *UplinkError
			var perm *PermanentError
			if errors.As(sendErr, &uplink) {
				next.Status = "queued"
				next.LastError = uplink.Error()
				exp := min(next.Attempts-1, 4)
				backoff := time.Duration(10*(1<<exp)) * time.Second
				if backoff > 120*time.Second {
					backoff = 120 * time.Second
				}
				next.NextAttempt = o.now().Add(backoff)
			} else if errors.As(sendErr, &perm) {
				next.Status = "failed"
				next.LastError = perm.Error()
			} else {
				next.Status = "unconfirmed"
				next.SentAt = o.now()
				next.LastError = "delivery unconfirmed (SMS sender error)"
			}
		}
		_ = o.recordRow(next)
		o.mu.Unlock()
	}

	return sent
}

// Snapshot returns current outbox counters and up to `limit` newest messages.
func (o *Outbox) Snapshot(limit int) OutboxSnapshot {
	if limit <= 0 {
		limit = 20
	}
	o.mu.Lock()
	defer o.mu.Unlock()

	snap := OutboxSnapshot{
		Messages: make([]OutboundMessage, 0, min(limit, len(o.messages))),
	}
	for _, m := range o.messages {
		switch m.Status {
		case "queued", "sending":
			snap.Queued++
		case "sent":
			snap.Sent++
		case "unconfirmed":
			snap.Unconfirmed++
		case "failed":
			snap.Failed++
		case "suppressed":
			snap.Suppressed++
		case "deferred":
			snap.Deferred++
		}
	}
	start := len(o.messages) - limit
	if start < 0 {
		start = 0
	}
	for i := len(o.messages) - 1; i >= start; i-- {
		snap.Messages = append(snap.Messages, *o.messages[i])
	}
	return snap
}
