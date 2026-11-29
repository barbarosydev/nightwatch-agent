package policy

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/barbarosydev/nightwatch-agent/internal/guardrails"
	"github.com/barbarosydev/nightwatch-agent/internal/models"
)

// DefaultPolicyYAML is the canonical default written to ~/.nightwatch/policy.yaml.
const DefaultPolicyYAML = `# Nightwatch execution policy
# All built-in actions are safely simulated; raw logs never leave the machine.
version: 1

auto:
  restart_service:
    - upload-agent
    - tls-tunnel
    - av-scanner
    - sync-worker
    - bundle-packager
    - telemetry-shipper
    - disk-monitor
    - spool-cleaner
    - ingest-gate
    - metrics-collector
  free_disk:
    - /var/spool/
    - /tmp
    - /var/tmp
    - /var/log
    - /mnt/offload-cache
  retry_upload: true

ask:
  quarantine_upload: true

never:
  services:
    - sshd
    - systemd
    - systemd-journald
    - kernel
    - firewalld
    - auditd
  mounts:
    - /
    - /boot
    - /etc
    - /usr

escalation:
  sms: on-call-primary
  voice: after 5m unacknowledged
  quiet_hours: 22:00-07:00
  approval:
    local_fallback: true
`

var (
	defaultAutoServices = []string{
		"upload-agent", "tls-tunnel", "av-scanner", "sync-worker",
		"bundle-packager", "telemetry-shipper", "disk-monitor",
		"spool-cleaner", "ingest-gate", "metrics-collector",
	}
	defaultAutoMounts = []string{"/var/spool/", "/tmp", "/var/tmp", "/var/log", "/mnt/offload-cache"}
	voiceDelayRe      = regexp.MustCompile(`(?i)(?:after\s+)?(\d+)\s*(s|sec|secs|seconds?|m|min|mins|minutes?|h|hr|hours?)(?:\s+unacknowledged)?`)
	quietHoursRe      = regexp.MustCompile(`^(\d{2}):(\d{2})-(\d{2}):(\d{2})$`)
)

// ApprovalConfig controls step-up approval fallback behavior.
type ApprovalConfig struct {
	LocalFallback bool `yaml:"local_fallback"`
}

// EscalationConfig controls SMS, voice delay, quiet hours, and local approval fallback.
type EscalationConfig struct {
	SMS        string         `yaml:"sms"`
	Voice      string         `yaml:"voice"`
	QuietHours string         `yaml:"quiet_hours"`
	Approval   ApprovalConfig `yaml:"approval"`
}

// Config is the normalized in-memory policy representation.
type Config struct {
	Version int

	// Per-tool target allowlists & boolean lane flags.
	AutoRestartServices []string
	AutoFreeDiskMounts  []string
	AutoRetryUpload     bool
	AutoQuarantine      bool

	AskTools   map[models.ToolName]bool
	NeverTools map[models.ToolName]bool

	NeverServices []string
	NeverMounts   []string

	Escalation EscalationConfig
}

type rawPolicy struct {
	Version    int              `yaml:"version"`
	Auto       yaml.Node        `yaml:"auto"`
	Ask        yaml.Node        `yaml:"ask"`
	Never      yaml.Node        `yaml:"never"`
	Always     []string         `yaml:"always"`
	Protected  rawProtected     `yaml:"protected"`
	Escalation EscalationConfig `yaml:"escalation"`
}

type rawProtected struct {
	Services []string `yaml:"services"`
	Mounts   []string `yaml:"mounts"`
}

// EnsureDefault creates ~/.nightwatch/policy.yaml with DefaultPolicyYAML if missing.
func EnsureDefault(path string) (bool, error) {
	if _, err := os.Stat(path); err == nil {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	if err := os.WriteFile(path, []byte(DefaultPolicyYAML), 0o600); err != nil {
		return false, err
	}
	return true, nil
}

// Load reads and validates a policy YAML file within a confined directory root.
func Load(path string) (*Config, error) {
	abs, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(filepath.Dir(abs))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(filepath.Base(abs))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const maxPolicyBytes = 1 << 20
	data, err := io.ReadAll(io.LimitReader(f, maxPolicyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPolicyBytes {
		return nil, fmt.Errorf("policy file exceeds %d bytes", maxPolicyBytes)
	}
	return Parse(data)
}

// Parse parses either the canonical map policy.yaml or the flat-list shorthand.
func Parse(data []byte) (*Config, error) {
	var raw rawPolicy
	raw.Escalation.Approval.LocalFallback = true
	raw.Escalation.SMS = "on-call-primary"
	raw.Escalation.Voice = "after 5m unacknowledged"

	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse policy yaml: %w", err)
	}
	if raw.Version == 0 {
		raw.Version = 1
	}
	if raw.Version != 1 {
		return nil, fmt.Errorf("unsupported policy version %d (expected 1)", raw.Version)
	}

	cfg := &Config{
		Version:       raw.Version,
		AskTools:      map[models.ToolName]bool{},
		NeverTools:    map[models.ToolName]bool{},
		NeverServices: append([]string{}, raw.Protected.Services...),
		NeverMounts:   append([]string{}, raw.Protected.Mounts...),
		Escalation:    raw.Escalation,
	}

	if err := parseAutoNode(&raw.Auto, cfg); err != nil {
		return nil, err
	}
	if err := parseAskNode(&raw.Ask, cfg); err != nil {
		return nil, err
	}
	if err := parseNeverNode(&raw.Never, cfg); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func parseAutoNode(node *yaml.Node, cfg *Config) error {
	if node == nil || node.Kind == 0 {
		return nil
	}
	switch node.Kind {
	case yaml.SequenceNode:
		var tools []string
		if err := node.Decode(&tools); err != nil {
			return fmt.Errorf("auto list: %w", err)
		}
		for _, t := range tools {
			switch models.ToolName(strings.TrimSpace(t)) {
			case models.ToolRestartService:
				cfg.AutoRestartServices = append([]string{}, defaultAutoServices...)
			case models.ToolFreeDisk:
				cfg.AutoFreeDiskMounts = append([]string{}, defaultAutoMounts...)
			case models.ToolRetryUpload:
				cfg.AutoRetryUpload = true
			case models.ToolQuarantineUpload:
				cfg.AutoQuarantine = true
			case models.ToolEscalate, models.ToolIgnore:
				// always allowed
			default:
				return fmt.Errorf("unknown tool %q in auto", t)
			}
		}
	case yaml.MappingNode:
		var m map[string]yaml.Node
		if err := node.Decode(&m); err != nil {
			return fmt.Errorf("auto map: %w", err)
		}
		for k, v := range m {
			switch models.ToolName(k) {
			case models.ToolRestartService:
				if v.Kind == yaml.ScalarNode {
					var b bool
					if err := v.Decode(&b); err == nil && b {
						cfg.AutoRestartServices = append([]string{}, defaultAutoServices...)
						continue
					}
				}
				var list []string
				if err := v.Decode(&list); err != nil {
					return fmt.Errorf("auto.restart_service must be list of services: %w", err)
				}
				cfg.AutoRestartServices = list
			case models.ToolFreeDisk:
				if v.Kind == yaml.ScalarNode {
					var b bool
					if err := v.Decode(&b); err == nil && b {
						cfg.AutoFreeDiskMounts = append([]string{}, defaultAutoMounts...)
						continue
					}
				}
				var list []string
				if err := v.Decode(&list); err != nil {
					return fmt.Errorf("auto.free_disk must be list of mounts: %w", err)
				}
				cfg.AutoFreeDiskMounts = list
			case models.ToolRetryUpload:
				var b bool
				if err := v.Decode(&b); err != nil {
					return fmt.Errorf("auto.retry_upload must be bool: %w", err)
				}
				cfg.AutoRetryUpload = b
			case models.ToolQuarantineUpload:
				var b bool
				if err := v.Decode(&b); err != nil {
					return fmt.Errorf("auto.quarantine_upload must be bool: %w", err)
				}
				cfg.AutoQuarantine = b
			default:
				return fmt.Errorf("unknown key %q in auto", k)
			}
		}
	default:
		return fmt.Errorf("auto must be a mapping or list")
	}
	return nil
}

func parseAskNode(node *yaml.Node, cfg *Config) error {
	if node == nil || node.Kind == 0 {
		return nil
	}
	switch node.Kind {
	case yaml.SequenceNode:
		var tools []string
		if err := node.Decode(&tools); err != nil {
			return fmt.Errorf("ask list: %w", err)
		}
		for _, t := range tools {
			tn, ok := models.ValidTool(strings.TrimSpace(t))
			if !ok {
				return fmt.Errorf("unknown tool %q in ask", t)
			}
			cfg.AskTools[tn] = true
		}
	case yaml.MappingNode:
		var m map[string]bool
		if err := node.Decode(&m); err != nil {
			return fmt.Errorf("ask map: %w", err)
		}
		for k, enabled := range m {
			tn, ok := models.ValidTool(k)
			if !ok {
				return fmt.Errorf("unknown tool %q in ask", k)
			}
			if enabled {
				cfg.AskTools[tn] = true
			}
		}
	default:
		return fmt.Errorf("ask must be a mapping or list")
	}
	return nil
}

func parseNeverNode(node *yaml.Node, cfg *Config) error {
	if node == nil || node.Kind == 0 {
		return nil
	}
	switch node.Kind {
	case yaml.SequenceNode:
		var tools []string
		if err := node.Decode(&tools); err != nil {
			return fmt.Errorf("never list: %w", err)
		}
		for _, t := range tools {
			tn, ok := models.ValidTool(strings.TrimSpace(t))
			if !ok {
				return fmt.Errorf("unknown tool %q in never", t)
			}
			cfg.NeverTools[tn] = true
		}
	case yaml.MappingNode:
		var m map[string]yaml.Node
		if err := node.Decode(&m); err != nil {
			return fmt.Errorf("never map: %w", err)
		}
		for k, v := range m {
			switch k {
			case "services":
				var list []string
				if err := v.Decode(&list); err != nil {
					return fmt.Errorf("never.services must be list: %w", err)
				}
				cfg.NeverServices = append(cfg.NeverServices, list...)
			case "mounts":
				var list []string
				if err := v.Decode(&list); err != nil {
					return fmt.Errorf("never.mounts must be list: %w", err)
				}
				cfg.NeverMounts = append(cfg.NeverMounts, list...)
			case "tools":
				var list []string
				if err := v.Decode(&list); err != nil {
					return fmt.Errorf("never.tools must be list: %w", err)
				}
				for _, t := range list {
					tn, ok := models.ValidTool(t)
					if !ok {
						return fmt.Errorf("unknown tool %q in never.tools", t)
					}
					cfg.NeverTools[tn] = true
				}
			default:
				tn, ok := models.ValidTool(k)
				if !ok {
					return fmt.Errorf("unknown key %q in never", k)
				}
				var b bool
				if err := v.Decode(&b); err != nil {
					return fmt.Errorf("never.%s must be bool: %w", k, err)
				}
				if b {
					cfg.NeverTools[tn] = true
				}
			}
		}
	default:
		return fmt.Errorf("never must be a mapping or list")
	}
	return nil
}

// Validate checks escalation syntax (voice delay and quiet hours).
func (c *Config) Validate() error {
	if _, _, err := parseVoiceDelay(c.Escalation.Voice); err != nil {
		return err
	}
	if strings.TrimSpace(c.Escalation.QuietHours) != "" && strings.ToLower(strings.TrimSpace(c.Escalation.QuietHours)) != "off" {
		if _, _, _, _, err := parseQuietHours(c.Escalation.QuietHours); err != nil {
			return err
		}
	}
	return nil
}

// VoiceDelay returns the configured voice escalation wait duration and whether voice escalation is enabled.
func (c *Config) VoiceDelay() (time.Duration, bool) {
	d, on, err := parseVoiceDelay(c.Escalation.Voice)
	if err != nil {
		return 0, false
	}
	return d, on
}

func parseVoiceDelay(raw string) (time.Duration, bool, error) {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" || s == "off" || s == "false" || s == "none" {
		return 0, false, nil
	}
	m := voiceDelayRe.FindStringSubmatch(s)
	if len(m) != 3 {
		return 0, false, fmt.Errorf("invalid escalation.voice value %q (expected e.g. 'after 5m unacknowledged' or 'off')", raw)
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n <= 0 {
		return 0, false, fmt.Errorf("invalid duration in escalation.voice %q", raw)
	}
	switch {
	case strings.HasPrefix(m[2], "s"):
		return time.Duration(n) * time.Second, true, nil
	case strings.HasPrefix(m[2], "m"):
		return time.Duration(n) * time.Minute, true, nil
	case strings.HasPrefix(m[2], "h"):
		return time.Duration(n) * time.Hour, true, nil
	default:
		return 0, false, fmt.Errorf("unsupported unit in escalation.voice %q", raw)
	}
}

func parseQuietHours(raw string) (startH, startM, endH, endM int, err error) {
	m := quietHoursRe.FindStringSubmatch(strings.TrimSpace(raw))
	if len(m) != 5 {
		return 0, 0, 0, 0, fmt.Errorf("invalid escalation.quiet_hours %q (expected HH:MM-HH:MM)", raw)
	}
	startH, _ = strconv.Atoi(m[1])
	startM, _ = strconv.Atoi(m[2])
	endH, _ = strconv.Atoi(m[3])
	endM, _ = strconv.Atoi(m[4])
	if startH > 23 || endH > 23 || startM > 59 || endM > 59 {
		return 0, 0, 0, 0, fmt.Errorf("out-of-range escalation.quiet_hours %q", raw)
	}
	return startH, startM, endH, endM, nil
}

// InQuietHours reports whether t falls within the configured quiet_hours window.
func (c *Config) InQuietHours(t time.Time) bool {
	raw := strings.TrimSpace(c.Escalation.QuietHours)
	if raw == "" || strings.EqualFold(raw, "off") {
		return false
	}
	sh, sm, eh, em, err := parseQuietHours(raw)
	if err != nil {
		return false
	}
	cur := t.Hour()*60 + t.Minute()
	start := sh*60 + sm
	end := eh*60 + em
	if start == end {
		return false
	}
	if start < end {
		return cur >= start && cur < end
	}
	// Overnight wrap (e.g. 22:00-07:00).
	return cur >= start || cur < end
}

// SMSEnabled reports whether policy allows SMS paging.
func (c *Config) SMSEnabled() bool {
	s := strings.TrimSpace(strings.ToLower(c.Escalation.SMS))
	return s != "off" && s != "false" && s != "none"
}

// SummaryStats returns counts for `nightwatch policy check`.
func (c *Config) SummaryStats() (activeTools int, protectedServices int, protectedMounts int) {
	return 4, len(c.NeverServices), len(c.NeverMounts)
}

// Evaluate applies deterministic policy rules to a validated tool call.
// Protected targets (`never.services`, `never.mounts`) ALWAYS win.
func (c *Config) Evaluate(call models.ToolCall) models.PolicyDecision {
	// escalate and ignore never mutate the host and are always permitted.
	if call.Name == models.ToolEscalate || call.Name == models.ToolIgnore {
		reason := "Paging a human is always allowed"
		if call.Name == models.ToolIgnore {
			reason = "Ignoring noise changes nothing on the host"
		}
		return models.PolicyDecision{
			ProposedCall:   call,
			EffectiveCall:  call,
			Lane:           models.LaneAuto,
			ApprovalStatus: models.ApprovalNotRequired,
			Reason:         reason,
		}
	}

	// Hard target protections always take precedence over auto/ask.
	if call.Name == models.ToolRestartService {
		svc, _ := call.Arguments["service"].(string)
		if containsString(c.NeverServices, svc) {
			return blockDecision(call, fmt.Sprintf("Policy blocked restart of protected service %s", svc), svc,
				fmt.Sprintf("Blocked: %s is a protected service", svc))
		}
	}
	if call.Name == models.ToolFreeDisk {
		mount, _ := call.Arguments["mount"].(string)
		if matchesBlockedMount(mount, c.NeverMounts) {
			return blockDecision(call, fmt.Sprintf("Policy blocked disk cleanup on protected mount %s", mount), "filesystem",
				fmt.Sprintf("Blocked: %s is a protected mount", mount))
		}
	}

	// Tool-level NEVER lane.
	if c.NeverTools[call.Name] {
		return blockDecision(call, fmt.Sprintf("Policy placed %s in NEVER lane", call.Name), "policy",
			fmt.Sprintf("Blocked: %s is in the NEVER lane", call.Name))
	}

	// Tool-level ASK lane (requires human approval code).
	if c.AskTools[call.Name] {
		return models.PolicyDecision{
			ProposedCall:   call,
			EffectiveCall:  call,
			Lane:           models.LaneAsk,
			ApprovalStatus: models.ApprovalPending,
			Reason:         fmt.Sprintf("%s requires human approval", call.Name),
		}
	}

	// Per-tool AUTO checks (fail closed if target not explicitly allowlisted).
	switch call.Name {
	case models.ToolRestartService:
		svc, _ := call.Arguments["service"].(string)
		if !containsString(c.AutoRestartServices, svc) {
			return blockDecision(call, fmt.Sprintf("Policy blocked restart of non-allowlisted service %s", svc), svc,
				fmt.Sprintf("Blocked: %s is not in auto.restart_service", svc))
		}
		return models.PolicyDecision{
			ProposedCall:   call,
			EffectiveCall:  call,
			Lane:           models.LaneAuto,
			ApprovalStatus: models.ApprovalNotRequired,
			Reason:         fmt.Sprintf("%s is allowed to auto-restart", svc),
		}

	case models.ToolFreeDisk:
		mount, _ := call.Arguments["mount"].(string)
		matchedPrefix := matchingAllowedMount(mount, c.AutoFreeDiskMounts)
		if matchedPrefix == "" {
			return blockDecision(call, fmt.Sprintf("Policy blocked disk cleanup on non-allowlisted mount %s", mount), "filesystem",
				fmt.Sprintf("Blocked: %s is outside auto.free_disk prefixes", mount))
		}
		return models.PolicyDecision{
			ProposedCall:   call,
			EffectiveCall:  call,
			Lane:           models.LaneAuto,
			ApprovalStatus: models.ApprovalNotRequired,
			Reason:         fmt.Sprintf("%s is allowed to auto-clean", matchedPrefix),
		}

	case models.ToolRetryUpload:
		if !c.AutoRetryUpload {
			return blockDecision(call, "Policy blocked retry_upload (not enabled in auto/ask)", "policy",
				"Blocked: retry_upload is not enabled")
		}
		return models.PolicyDecision{
			ProposedCall:   call,
			EffectiveCall:  call,
			Lane:           models.LaneAuto,
			ApprovalStatus: models.ApprovalNotRequired,
			Reason:         "retry_upload is allowed automatically",
		}

	case models.ToolQuarantineUpload:
		if c.AutoQuarantine {
			return models.PolicyDecision{
				ProposedCall:   call,
				EffectiveCall:  call,
				Lane:           models.LaneAuto,
				ApprovalStatus: models.ApprovalNotRequired,
				Reason:         "quarantine_upload is allowed automatically",
			}
		}
		return blockDecision(call, "Policy blocked quarantine_upload (not enabled in auto/ask)", "policy",
			"Blocked: quarantine_upload is not enabled")
	}

	return blockDecision(call, fmt.Sprintf("Policy blocked unknown tool %s", call.Name), "policy",
		"Blocked by default fail-closed policy")
}

func blockDecision(call models.ToolCall, summary, component, reason string) models.PolicyDecision {
	return models.PolicyDecision{
		ProposedCall:          call,
		EffectiveCall:         guardrails.MakeGuardrailEscalation(summary, component),
		Lane:                  models.LaneNever,
		ApprovalStatus:        models.ApprovalNotRequired,
		UnsafeProposalBlocked: true,
		Reason:                reason,
	}
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if strings.TrimSpace(s) == target {
			return true
		}
	}
	return false
}

func normalizeMount(m string) string {
	n := strings.TrimRight(strings.TrimSpace(m), "/")
	if n == "" {
		return "/"
	}
	return n
}

func matchesBlockedMount(mount string, blocked []string) bool {
	m := normalizeMount(mount)
	for _, raw := range blocked {
		b := normalizeMount(raw)
		if b == "/" {
			if m == "/" {
				return true
			}
			continue
		}
		if m == b || strings.HasPrefix(m, b+"/") {
			return true
		}
	}
	return false
}

func matchingAllowedMount(mount string, prefixes []string) string {
	m := normalizeMount(mount)
	for _, raw := range prefixes {
		p := normalizeMount(raw)
		if p == "/" {
			continue // never allow root as wildcard
		}
		if m == p || strings.HasPrefix(m, p+"/") {
			return raw
		}
	}
	return ""
}

// SimulateExecution deterministically simulates the action without touching the host OS.
func SimulateExecution(incidentID string, decision models.PolicyDecision, dryRun bool) models.ExecutionOutcome {
	call := decision.EffectiveCall
	if dryRun {
		return models.ExecutionOutcome{
			IncidentID: incidentID,
			Status:     models.ExecDryRun,
			ToolCall:   call,
			Effect:     fmt.Sprintf("[DRY-RUN] Would execute %s (%s); no action or page taken.", call.Name, decision.Lane),
		}
	}
	if decision.ApprovalStatus == models.ApprovalPending {
		return models.ExecutionOutcome{
			IncidentID: incidentID,
			Status:     models.ExecPendingApproval,
			ToolCall:   call,
			Effect:     fmt.Sprintf("[HOLD] %s paused awaiting human approval.", call.Name),
		}
	}
	if decision.ApprovalStatus == models.ApprovalRejected {
		return models.ExecutionOutcome{
			IncidentID: incidentID,
			Status:     models.ExecRejected,
			ToolCall:   call,
			Effect:     fmt.Sprintf("[REJECTED] Operator declined %s.", call.Name),
		}
	}

	var effect string
	switch call.Name {
	case models.ToolRestartService:
		effect = fmt.Sprintf("[SIMULATED] Restarted service %v cleanly.", call.Arguments["service"])
	case models.ToolFreeDisk:
		effect = fmt.Sprintf("[SIMULATED] Cleared stale spool files on %v.", call.Arguments["mount"])
	case models.ToolRetryUpload:
		effect = fmt.Sprintf("[SIMULATED] Re-queued upload bundle %v.", call.Arguments["file_id"])
	case models.ToolQuarantineUpload:
		effect = fmt.Sprintf("[SIMULATED] Quarantined %v (reason=%v).", call.Arguments["file_id"], call.Arguments["reason"])
	case models.ToolEscalate:
		effect = fmt.Sprintf("[SIMULATED] Escalated (%v) %v: %v", call.Arguments["severity"], call.Arguments["component"], call.Arguments["summary"])
	case models.ToolIgnore:
		effect = "[SIMULATED] Harmless noise suppressed."
	default:
		effect = "[SIMULATED] Completed."
	}

	return models.ExecutionOutcome{
		IncidentID: incidentID,
		Status:     models.ExecSimulated,
		ToolCall:   call,
		Effect:     effect,
	}
}
