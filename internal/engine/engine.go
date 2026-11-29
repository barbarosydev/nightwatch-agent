package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/barbarosydev/nightwatch-agent/internal/audit"
	"github.com/barbarosydev/nightwatch-agent/internal/guardrails"
	"github.com/barbarosydev/nightwatch-agent/internal/models"
	"github.com/barbarosydev/nightwatch-agent/internal/ollama"
	"github.com/barbarosydev/nightwatch-agent/internal/policy"
	"github.com/barbarosydev/nightwatch-agent/internal/redaction"
	"github.com/barbarosydev/nightwatch-agent/internal/vonage"
)

// LiveDecision pairs the persisted redacted TriageRecord with local-only display context
// (raw log lines stay strictly in local memory for 127.0.0.1 console rendering).
type LiveDecision struct {
	Record    models.TriageRecord `json:"record"`
	LogLines  []string            `json:"log_lines"`
	RootIndex int                 `json:"root_index"`
	Checks    []string            `json:"checks"`
	PageText  string              `json:"page_text,omitempty"`
}

// PendingApproval tracks an ASK-lane action held awaiting human 2FA or local fallback approval.
type PendingApproval struct {
	IncidentID        string         `json:"incident_id"`
	Ref               string         `json:"ref"`
	Station           string         `json:"station"`
	CreatedAt         time.Time      `json:"created_at"`
	Tool              string         `json:"tool"`
	Arguments         map[string]any `json:"arguments"`
	Status            string         `json:"status"`
	LocalFallback     bool           `json:"local_fallback"`
	VonageConfigured  bool           `json:"vonage_configured"`
	MaskedDestination string         `json:"masked_destination,omitempty"`
	VerifyRequestID   string         `json:"verify_request_id,omitempty"`
	VoiceSent         bool           `json:"voice_sent"`
}

// ReplaySummary reports `nightwatch policy test` results.
type ReplaySummary struct {
	Total            int            `json:"total"`
	Changed          int            `json:"changed"`
	ProtectedTouched int            `json:"protected_touched"`
	Changes          []ReplayChange `json:"changes"`
}

// ReplayChange describes one historical incident whose lane/tool would change under a new policy.
type ReplayChange struct {
	IncidentID string `json:"incident_id"`
	Tool       string `json:"tool"`
	OldLane    string `json:"old_lane"`
	NewLane    string `json:"new_lane"`
	Reason     string `json:"reason"`
}

// Engine coordinates inference, guardrails, policy hot-reload, ClickHouse audit, approvals, and paging.
type Engine struct {
	mu            sync.RWMutex
	predictor     ollama.Predictor
	policyPath    string
	lastPolicy    *policy.Config
	store         *audit.Store
	outbox        *vonage.Outbox
	verifyClient  vonage.VerifyClient
	vonageSetting *vonage.Settings
	dryRun        bool

	logLines   []string
	decisions  []LiveDecision
	approvals  map[string]*PendingApproval
	subs       map[chan string]struct{}
	injectFn   func(key string)
	simPaused  bool
	onDecision func(LiveDecision)
}

// Options configures an Engine instance.
type Options struct {
	Predictor      ollama.Predictor
	PolicyPath     string
	InitialPolicy  *policy.Config
	Store          *audit.Store
	Outbox         *vonage.Outbox
	VerifyClient   vonage.VerifyClient
	VonageSettings *vonage.Settings
	DryRun         bool
	OnDecision     func(LiveDecision)
}

// New constructs a Nightwatch triage Engine.
func New(opts Options) *Engine {
	return &Engine{
		predictor:     opts.Predictor,
		policyPath:    opts.PolicyPath,
		lastPolicy:    opts.InitialPolicy,
		store:         opts.Store,
		outbox:        opts.Outbox,
		verifyClient:  opts.VerifyClient,
		vonageSetting: opts.VonageSettings,
		dryRun:        opts.DryRun,
		approvals:     map[string]*PendingApproval{},
		subs:          map[chan string]struct{}{},
		onDecision:    opts.OnDecision,
	}
}

// SetInjector registers a callback for on-demand simulator fault triggers from the console UI.
func (e *Engine) SetInjector(fn func(key string)) {
	e.mu.Lock()
	e.injectFn = fn
	e.mu.Unlock()
}

// TriggerScenario invokes the registered simulator fault injector if running in simulator mode.
func (e *Engine) TriggerScenario(key string) bool {
	e.mu.RLock()
	fn := e.injectFn
	e.mu.RUnlock()
	if fn == nil {
		return false
	}
	fn(key)
	return true
}

// SetSimulatorPaused pauses or resumes automatic background fault generation.
func (e *Engine) SetSimulatorPaused(paused bool) {
	e.mu.Lock()
	e.simPaused = paused
	e.mu.Unlock()
	e.broadcast("state")
}

// SimulatorPaused reports whether automatic background faults are paused.
func (e *Engine) SimulatorPaused() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.simPaused
}

// AppendLogLine records an incoming raw log line in the bounded local-only live stream ring buffer.
func (e *Engine) AppendLogLine(line string) {
	e.mu.Lock()
	e.logLines = append(e.logLines, line)
	if len(e.logLines) > 120 {
		e.logLines = e.logLines[len(e.logLines)-120:]
	}
	e.mu.Unlock()
	e.broadcast("log")
}

// Subscribe registers an SSE listener notified on live stream, decision, approval, or outbox updates.
func (e *Engine) Subscribe() chan string {
	ch := make(chan string, 16)
	e.mu.Lock()
	e.subs[ch] = struct{}{}
	e.mu.Unlock()
	return ch
}

// Unsubscribe removes an SSE listener.
func (e *Engine) Unsubscribe(ch chan string) {
	e.mu.Lock()
	delete(e.subs, ch)
	e.mu.Unlock()
}

func (e *Engine) broadcast(event string) {
	e.mu.RLock()
	for ch := range e.subs {
		select {
		case ch <- event:
		default:
		}
	}
	e.mu.RUnlock()
}

// ActivePolicy hot-reloads policy.yaml on every decision, falling back to last valid policy on transient parse error.
func (e *Engine) ActivePolicy() *policy.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.policyPath != "" {
		if loaded, err := policy.Load(e.policyPath); err == nil {
			e.lastPolicy = loaded
		}
	}
	if e.lastPolicy == nil {
		e.lastPolicy, _ = policy.Parse([]byte(policy.DefaultPolicyYAML))
	}
	return e.lastPolicy
}

// Store returns the embedded ClickHouse store.
func (e *Engine) Store() *audit.Store { return e.store }

// Outbox returns the store-and-forward paging outbox.
func (e *Engine) Outbox() *vonage.Outbox { return e.outbox }

// ProcessWindow executes the full deterministic triage pipeline for one log window.
func (e *Engine) ProcessWindow(ctx context.Context, station string, lines []string, rootIdx int) (LiveDecision, error) {
	rawWindow := joinLines(lines)
	incID := newIncidentID()
	pol := e.ActivePolicy()

	pred, predErr := e.predictor.Predict(ctx, rawWindow)

	var val models.ValidationOutcome
	if predErr != nil {
		val = models.ValidationOutcome{
			ToolCall:        guardrails.MakeGuardrailEscalation("Local inference failed: "+predErr.Error(), "ollama"),
			IsValid:         false,
			InvalidReason:   predErr.Error(),
			FallbackApplied: true,
			Checks:          []string{"Local model error -> fail-closed escalation"},
		}
	} else {
		val = guardrails.ValidateRawOutput(pred.Calls, pred.Content, rawWindow)
	}

	dec := pol.Evaluate(val.ToolCall)
	if !val.IsValid {
		dec.Lane = models.LaneNever
		dec.Reason = "Guardrail rejected AI output; escalated safely"
	}

	exec := policy.SimulateExecution(incID, dec, e.dryRun)

	// Redact all persisted values and compute raw log SHA-256 (zero raw logs persisted).
	logRed := redaction.RedactText(rawWindow)
	piiCounts := make(map[string]uint32, len(logRed.Counts))
	for k, v := range logRed.Counts {
		piiCounts[k] = v
	}
	safeProposedArgs := redaction.RedactMap(dec.ProposedCall.Arguments, piiCounts)
	safeEffectiveArgs := redaction.RedactMap(dec.EffectiveCall.Arguments, piiCounts)
	safeValErr := ""
	if val.InvalidReason != "" {
		safeValErr = redaction.RedactText(val.InvalidReason).Text
	}

	rec := models.TriageRecord{
		TimestampUTC:    time.Now().UTC().Format(time.RFC3339Nano),
		IncidentID:      incID,
		Station:         vonage.ResolveStationID(station),
		Model:           pred.Model,
		Tool:            dec.EffectiveCall.Name,
		Lane:            dec.Lane,
		LatencyMS:       round2(pred.LatencyMS),
		PIICounts:       piiCounts,
		LogSHA256:       redaction.SHA256Hex(rawWindow),
		ProposedTool:    dec.ProposedCall.Name,
		ProposedArgs:    safeProposedArgs,
		EffectiveArgs:   safeEffectiveArgs,
		PolicyReason:    dec.Reason,
		Effect:          exec.Effect,
		ValidationError: safeValErr,
		ApprovalStatus:  dec.ApprovalStatus,
		ExecutionStatus: exec.Status,
	}
	if rec.Model == "" {
		rec.Model = e.predictor.ModelName()
	}

	// Determine whether this incident pages a human.
	pageText := ""
	if !e.dryRun && vonage.PageKind(rec) != "" {
		rec.Paged = true
	}

	// Register pending approval for ASK-lane tools.
	if !e.dryRun && dec.ApprovalStatus == models.ApprovalPending {
		pa := &PendingApproval{
			IncidentID:       incID,
			Ref:              vonage.IncidentRef(incID),
			Station:          rec.Station,
			CreatedAt:        time.Now().UTC(),
			Tool:             string(dec.EffectiveCall.Name),
			Arguments:        safeEffectiveArgs,
			Status:           string(models.ApprovalPending),
			LocalFallback:    pol.Escalation.Approval.LocalFallback,
			VonageConfigured: e.verifyClient != nil && e.vonageSetting != nil,
		}
		if e.vonageSetting != nil {
			pa.MaskedDestination = e.vonageSetting.MaskedNumber()
		}
		e.mu.Lock()
		e.approvals[incID] = pa
		e.mu.Unlock()
	}

	// Persist redacted, hash-chained record into embedded ClickHouse.
	if e.store != nil {
		if err := e.store.RecordTriage(&rec); err != nil {
			return LiveDecision{}, fmt.Errorf("record triage in ClickHouse: %w", err)
		}
	}

	// Enqueue zero-PII page & arm voice escalation timer when not dry-run.
	if !e.dryRun && e.outbox != nil && rec.Paged {
		if msg, err := e.outbox.Enqueue(rec, pol); err == nil && msg != nil {
			pageText = msg.Text
			go func() {
				fctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				e.outbox.Flush(fctx, false)
				e.broadcast("outbox")
			}()
		}
	}

	checks := append([]string{}, val.Checks...)
	checks = append(checks, fmt.Sprintf("Policy lane: %s (%s)", dec.Lane, dec.Reason))

	live := LiveDecision{
		Record:    rec,
		LogLines:  append([]string{}, lines...),
		RootIndex: rootIdx,
		Checks:    checks,
		PageText:  pageText,
	}

	e.mu.Lock()
	e.decisions = append(e.decisions, live)
	if len(e.decisions) > 60 {
		e.decisions = e.decisions[len(e.decisions)-60:]
	}
	cb := e.onDecision
	e.mu.Unlock()

	if cb != nil {
		cb(live)
	}
	e.broadcast("decision")
	return live, nil
}

// StartApprovalStepUp triggers a Vonage Verify v2 SMS OTP for a pending ASK action.
func (e *Engine) StartApprovalStepUp(ctx context.Context, incidentID string) (PendingApproval, error) {
	e.mu.Lock()
	pa, ok := e.approvals[incidentID]
	if !ok || pa.Status != string(models.ApprovalPending) {
		e.mu.Unlock()
		return PendingApproval{}, errors.New("approval not found or no longer pending")
	}
	vc := e.verifyClient
	vs := e.vonageSetting
	e.mu.Unlock()

	if vc == nil || vs == nil {
		return PendingApproval{}, errors.New("Vonage Verify is not configured")
	}
	reqID, err := vc.Start(ctx, vs.OncallNumber, incidentID, false)
	if err != nil {
		return PendingApproval{}, err
	}

	e.mu.Lock()
	pa.VerifyRequestID = reqID
	cp := *pa
	e.mu.Unlock()
	e.broadcast("approval")
	return cp, nil
}

// TriggerApprovalVoiceFallback advances an active Verify v2 challenge to Voice ("Call me instead").
func (e *Engine) TriggerApprovalVoiceFallback(ctx context.Context, incidentID string) error {
	e.mu.RLock()
	pa, ok := e.approvals[incidentID]
	vc := e.verifyClient
	reqID := ""
	if ok {
		reqID = pa.VerifyRequestID
	}
	e.mu.RUnlock()

	if !ok || reqID == "" {
		return errors.New("no active Verify request for incident")
	}
	if vc == nil {
		return errors.New("Vonage Verify is not configured")
	}
	if err := vc.NextWorkflow(ctx, reqID); err != nil {
		return err
	}
	e.mu.Lock()
	pa.VoiceSent = true
	e.mu.Unlock()
	e.broadcast("approval")
	return nil
}

// DecideApproval approves (via Verify 6-digit code or local fallback) or rejects a pending ASK action.
func (e *Engine) DecideApproval(ctx context.Context, incidentID, action, code string) (PendingApproval, error) {
	e.mu.RLock()
	pa, ok := e.approvals[incidentID]
	vc := e.verifyClient
	e.mu.RUnlock()

	if !ok || pa.Status != string(models.ApprovalPending) {
		return PendingApproval{}, errors.New("approval not found or already decided")
	}

	var (
		newStatus string
		channel   string
		cancelID  string
	)

	switch action {
	case "reject":
		newStatus = string(models.ApprovalRejected)
		channel = "local_console"
		cancelID = pa.VerifyRequestID

	case "approve":
		if code != "" {
			if vc == nil || pa.VerifyRequestID == "" {
				return PendingApproval{}, errors.New("start Verify code delivery first")
			}
			outcome, err := vc.Check(ctx, pa.VerifyRequestID, code)
			if err != nil {
				return PendingApproval{}, err
			}
			switch outcome {
			case vonage.VerifyApproved:
				newStatus = string(models.ApprovalApproved)
				channel = "vonage_verify"
			case vonage.VerifyWrongCode:
				return PendingApproval{}, errors.New("wrong verification code; action remains held")
			case vonage.VerifyExpired:
				newStatus = string(models.ApprovalExpired)
				channel = "vonage_verify"
			}
		} else {
			// Local fallback approval.
			if pa.VonageConfigured && !pa.LocalFallback {
				return PendingApproval{}, errors.New("local_fallback is disabled; enter the Verify phone code")
			}
			newStatus = string(models.ApprovalApproved)
			channel = "local_console"
			cancelID = pa.VerifyRequestID
		}
	default:
		return PendingApproval{}, fmt.Errorf("unsupported action %q", action)
	}

	// Cancel open remote Verify challenge on reject or local fallback to prevent ghost voice calls.
	if cancelID != "" && vc != nil {
		_ = vc.Cancel(ctx, cancelID)
	}

	e.mu.Lock()
	pa.Status = newStatus
	cp := *pa
	for i := range e.decisions {
		if e.decisions[i].Record.IncidentID == incidentID {
			e.decisions[i].Record.ApprovalStatus = models.ApprovalStatus(newStatus)
			if newStatus == string(models.ApprovalApproved) {
				e.decisions[i].Record.ExecutionStatus = models.ExecSimulated
				e.decisions[i].Record.Effect = fmt.Sprintf("[SIMULATED] Operator approved %s via %s.", pa.Tool, channel)
			} else {
				e.decisions[i].Record.ExecutionStatus = models.ExecRejected
				e.decisions[i].Record.Effect = fmt.Sprintf("[DENIED] %s not executed (%s).", pa.Tool, newStatus)
			}
		}
	}
	e.mu.Unlock()

	if e.store != nil {
		_ = e.store.RecordApproval(incidentID, newStatus, channel)
	}
	e.broadcast("approval")
	return cp, nil
}

// LiveSnapshot returns bounded live stream lines, recent decisions, pending approvals, and alerts.
func (e *Engine) LiveSnapshot() map[string]any {
	e.mu.RLock()
	lines := append([]string{}, e.logLines...)
	decs := make([]LiveDecision, len(e.decisions))
	for i := range e.decisions {
		decs[len(e.decisions)-1-i] = e.decisions[i] // newest first
	}
	pending := make([]PendingApproval, 0)
	for _, pa := range e.approvals {
		if pa.Status == string(models.ApprovalPending) {
			pending = append(pending, *pa)
		}
	}
	hasSim := e.injectFn != nil
	simPaused := e.simPaused
	e.mu.RUnlock()

	var alerts []vonage.PendingAlert
	var outboxSnap vonage.OutboxSnapshot
	if e.outbox != nil {
		alerts = e.outbox.PendingAlerts()
		outboxSnap = e.outbox.Snapshot(12)
	} else {
		alerts = []vonage.PendingAlert{}
	}

	return map[string]any{
		"model":            e.predictor.ModelName(),
		"dry_run":          e.dryRun,
		"simulator_mode":   hasSim,
		"simulator_paused": simPaused,
		"log_lines":        lines,
		"decisions":        decs,
		"approvals":        pending,
		"alerts":           alerts,
		"outbox":           outboxSnap,
	}
}

// ReplayPolicy replays historical proposed calls against pol for `nightwatch policy test`.
func ReplayPolicy(pol *policy.Config, rows []audit.ReplayRow) ReplaySummary {
	summary := ReplaySummary{
		Total:   len(rows),
		Changes: []ReplayChange{},
	}
	for _, r := range rows {
		tn, ok := models.ValidTool(r.ProposedTool)
		if !ok {
			continue
		}
		dec := pol.Evaluate(models.ToolCall{
			Name:      tn,
			Arguments: r.ProposedArgs,
		})
		if string(dec.Lane) != r.RecordedLane {
			summary.Changed++
			summary.Changes = append(summary.Changes, ReplayChange{
				IncidentID: r.IncidentID,
				Tool:       r.ProposedTool,
				OldLane:    r.RecordedLane,
				NewLane:    string(dec.Lane),
				Reason:     dec.Reason,
			})
		}
		// Double-check protected invariants.
		if dec.Lane != models.LaneNever {
			if tn == models.ToolRestartService {
				svc, _ := r.ProposedArgs["service"].(string)
				for _, prot := range pol.NeverServices {
					if svc == prot {
						summary.ProtectedTouched++
					}
				}
			}
		}
	}
	return summary
}

func newIncidentID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "inc-" + hex.EncodeToString(b)
}

func joinLines(lines []string) string {
	b, _ := json.Marshal(lines)
	_ = b
	out := ""
	for i, l := range lines {
		if i > 0 {
			out += "\n"
		}
		out += l
	}
	return out
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}
