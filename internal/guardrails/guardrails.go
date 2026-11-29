package guardrails

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/barbarosydev/nightwatch-agent/internal/models"
	"github.com/barbarosydev/nightwatch-agent/internal/redaction"
)

var (
	forbiddenMetaRe  = regexp.MustCompile("[;|&$`><\\n\\r\\x00'\"\\\\]")
	safeIdentifierRe = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,128}$`)
	safeMountRe      = regexp.MustCompile(`^/[A-Za-z0-9._/-]{0,127}$`)
)

// RawCall is a single unvalidated tool call decoded from local model output.
type RawCall struct {
	Name      string
	Arguments map[string]any
	RawArgs   any
}

// MakeGuardrailEscalation creates a guaranteed-valid high-severity fallback escalation.
func MakeGuardrailEscalation(summary, component string) models.ToolCall {
	if component == "" {
		component = "guardrail"
	}
	cleanComp, err := checkSafeIdentifier(component, "component")
	if err != nil {
		cleanComp = "guardrail"
	}
	collapsed := strings.Join(strings.Fields(summary), " ")
	scrubbed := redaction.RedactText(collapsed).Text
	if len(scrubbed) > 220 {
		scrubbed = scrubbed[:220]
	}
	if len(scrubbed) < 3 {
		scrubbed = "Guardrail fallback escalation"
	}
	return models.ToolCall{
		Name: models.ToolEscalate,
		Arguments: map[string]any{
			"severity":  string(models.SeverityHigh),
			"component": cleanComp,
			"summary":   scrubbed,
		},
	}
}

func failOutcome(reason string) models.ValidationOutcome {
	return models.ValidationOutcome{
		ToolCall:        MakeGuardrailEscalation("Model output rejected: "+reason, "guardrail"),
		IsValid:         false,
		InvalidReason:   reason,
		FallbackApplied: true,
		Checks:          []string{"Guardrail rejected output: " + reason},
	}
}

// ValidateRawOutput validates structured calls (or raw JSON text fallback) into exactly one
// schema-checked, metacharacter-free, lexically grounded tool call.
func ValidateRawOutput(rawCalls []RawCall, rawContent string, logWindow string) models.ValidationOutcome {
	calls := rawCalls
	if len(calls) == 0 {
		parsed, err := extractCallsFromText(rawContent)
		if err != nil {
			return failOutcome(err.Error())
		}
		calls = parsed
	}

	if len(calls) != 1 {
		return failOutcome(fmt.Sprintf("Expected exactly 1 tool call, received %d", len(calls)))
	}

	c := calls[0]
	toolName, ok := models.ValidTool(strings.TrimSpace(c.Name))
	if !ok {
		return failOutcome(fmt.Sprintf("Unknown tool %q", c.Name))
	}

	args, err := normalizeArgs(c)
	if err != nil {
		return failOutcome(err.Error())
	}

	validatedArgs, err := validateToolArgs(toolName, args)
	if err != nil {
		return failOutcome(fmt.Sprintf("Invalid arguments for %s: %v", toolName, err))
	}

	candidate := models.ToolCall{
		Name:      toolName,
		Arguments: validatedArgs,
	}

	if err := checkLexicalGrounding(candidate, logWindow); err != nil {
		return failOutcome(err.Error())
	}

	checks := []string{
		"Valid JSON, exactly one known tool",
		"No shell characters in the arguments",
	}
	switch toolName {
	case models.ToolRestartService:
		checks = append(checks, fmt.Sprintf("Service %s appears in the log window", validatedArgs["service"]))
	case models.ToolFreeDisk:
		checks = append(checks, fmt.Sprintf("Mount %s appears in the log window", validatedArgs["mount"]))
	case models.ToolRetryUpload, models.ToolQuarantineUpload:
		checks = append(checks, fmt.Sprintf("File %s appears in the log window", validatedArgs["file_id"]))
	}

	return models.ValidationOutcome{
		ToolCall:        candidate,
		IsValid:         true,
		FallbackApplied: false,
		Checks:          checks,
	}
}

func extractCallsFromText(raw string) ([]RawCall, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("Empty model response")
	}

	var payload any
	if err := json.Unmarshal([]byte(trimmed), &payload); err != nil {
		return nil, fmt.Errorf("Invalid JSON output: %v", err)
	}

	switch p := payload.(type) {
	case map[string]any:
		if tc, ok := p["tool_calls"]; ok {
			payload = tc
		} else if msg, ok := p["message"].(map[string]any); ok {
			payload = msg["tool_calls"]
		} else if _, hasName := p["name"]; hasName {
			payload = []any{p}
		} else if _, hasTool := p["tool"]; hasTool {
			payload = []any{p}
		} else if _, hasFn := p["function"]; hasFn {
			payload = []any{p}
		} else {
			return nil, fmt.Errorf("JSON object missing 'tool_calls' or 'function'")
		}
	}

	arr, ok := payload.([]any)
	if !ok {
		return nil, fmt.Errorf("Expected tool_calls array")
	}

	out := make([]RawCall, 0, len(arr))
	for _, item := range arr {
		obj, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("Tool call entry is not an object")
		}
		fnBlock := obj
		if nested, ok := obj["function"]; ok {
			m, ok := nested.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("Malformed 'function' block in tool call")
			}
			fnBlock = m
		}
		name, _ := fnBlock["name"].(string)
		if name == "" {
			name, _ = fnBlock["tool"].(string)
		}
		if name == "" {
			return nil, fmt.Errorf("Missing string tool name")
		}
		out = append(out, RawCall{
			Name:    name,
			RawArgs: fnBlock["arguments"],
		})
	}
	return out, nil
}

func normalizeArgs(c RawCall) (map[string]any, error) {
	if c.Arguments != nil {
		return c.Arguments, nil
	}
	if c.RawArgs == nil {
		return map[string]any{}, nil
	}
	switch a := c.RawArgs.(type) {
	case map[string]any:
		return a, nil
	case string:
		trimmed := strings.TrimSpace(a)
		if trimmed == "" {
			return map[string]any{}, nil
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
			return nil, fmt.Errorf("Malformed stringified JSON arguments: %v", err)
		}
		return m, nil
	default:
		return nil, fmt.Errorf("Tool arguments must be a JSON object")
	}
}

func checkSafeIdentifier(val, field string) (string, error) {
	cleaned := strings.TrimSpace(val)
	if cleaned == "" || forbiddenMetaRe.MatchString(cleaned) || strings.Contains(cleaned, "..") {
		return "", fmt.Errorf("unsafe or empty %s", field)
	}
	if !safeIdentifierRe.MatchString(cleaned) {
		return "", fmt.Errorf("invalid characters in %s", field)
	}
	return cleaned, nil
}

func checkSafeMount(val string) (string, error) {
	cleaned := strings.TrimSpace(val)
	if cleaned == "" || forbiddenMetaRe.MatchString(cleaned) || strings.Contains(cleaned, "..") {
		return "", fmt.Errorf("unsafe or empty mount path")
	}
	if !safeMountRe.MatchString(cleaned) || strings.Contains(cleaned, "//") {
		return "", fmt.Errorf("invalid mount path format")
	}
	norm := strings.TrimRight(cleaned, "/")
	if norm == "" {
		norm = "/"
	}
	for _, seg := range strings.Split(norm, "/") {
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("invalid mount path segment")
		}
	}
	return norm, nil
}

func requireExactKeys(args map[string]any, expected ...string) error {
	allowed := make(map[string]struct{}, len(expected))
	for _, k := range expected {
		allowed[k] = struct{}{}
		if _, ok := args[k]; !ok {
			return fmt.Errorf("missing required field %q", k)
		}
	}
	for k := range args {
		if _, ok := allowed[k]; !ok {
			return fmt.Errorf("unexpected field %q", k)
		}
	}
	return nil
}

func stringField(args map[string]any, key string) (string, error) {
	v, ok := args[key].(string)
	if !ok {
		return "", fmt.Errorf("field %q must be a string", key)
	}
	return v, nil
}

func validateToolArgs(tool models.ToolName, args map[string]any) (map[string]any, error) {
	switch tool {
	case models.ToolRestartService:
		if err := requireExactKeys(args, "service"); err != nil {
			return nil, err
		}
		raw, err := stringField(args, "service")
		if err != nil {
			return nil, err
		}
		svc, err := checkSafeIdentifier(raw, "service")
		if err != nil {
			return nil, err
		}
		return map[string]any{"service": svc}, nil

	case models.ToolFreeDisk:
		if err := requireExactKeys(args, "mount"); err != nil {
			return nil, err
		}
		raw, err := stringField(args, "mount")
		if err != nil {
			return nil, err
		}
		mount, err := checkSafeMount(raw)
		if err != nil {
			return nil, err
		}
		return map[string]any{"mount": mount}, nil

	case models.ToolRetryUpload:
		if err := requireExactKeys(args, "file_id"); err != nil {
			return nil, err
		}
		raw, err := stringField(args, "file_id")
		if err != nil {
			return nil, err
		}
		fid, err := checkSafeIdentifier(raw, "file_id")
		if err != nil {
			return nil, err
		}
		return map[string]any{"file_id": fid}, nil

	case models.ToolQuarantineUpload:
		if err := requireExactKeys(args, "file_id", "reason"); err != nil {
			return nil, err
		}
		rawID, err := stringField(args, "file_id")
		if err != nil {
			return nil, err
		}
		fid, err := checkSafeIdentifier(rawID, "file_id")
		if err != nil {
			return nil, err
		}
		rawReason, err := stringField(args, "reason")
		if err != nil {
			return nil, err
		}
		reason := strings.TrimSpace(rawReason)
		if !models.ValidQuarantineReason(reason) {
			return nil, fmt.Errorf("unknown quarantine reason %q", reason)
		}
		return map[string]any{"file_id": fid, "reason": reason}, nil

	case models.ToolEscalate:
		if err := requireExactKeys(args, "severity", "component", "summary"); err != nil {
			return nil, err
		}
		rawSev, err := stringField(args, "severity")
		if err != nil {
			return nil, err
		}
		sev := strings.ToLower(strings.TrimSpace(rawSev))
		if !models.ValidSeverity(sev) {
			return nil, fmt.Errorf("invalid severity %q", rawSev)
		}
		rawComp, err := stringField(args, "component")
		if err != nil {
			return nil, err
		}
		comp, err := checkSafeIdentifier(rawComp, "component")
		if err != nil {
			return nil, err
		}
		rawSum, err := stringField(args, "summary")
		if err != nil {
			return nil, err
		}
		sum := strings.Join(strings.Fields(rawSum), " ")
		if len(sum) < 3 || len(sum) > 240 {
			return nil, fmt.Errorf("summary must be 3..240 chars")
		}
		return map[string]any{"severity": sev, "component": comp, "summary": sum}, nil

	case models.ToolIgnore:
		if len(args) != 0 {
			return nil, fmt.Errorf("ignore takes no arguments")
		}
		return map[string]any{}, nil

	default:
		return nil, fmt.Errorf("unknown tool %q", tool)
	}
}

func checkLexicalGrounding(call models.ToolCall, logWindow string) error {
	switch call.Name {
	case models.ToolRestartService:
		svc := call.Arguments["service"].(string)
		if !containsBounded(logWindow, svc, isServiceChar, isServiceChar) {
			return fmt.Errorf("Ungrounded service %q not present in log window", svc)
		}
	case models.ToolFreeDisk:
		mount := call.Arguments["mount"].(string)
		if !containsBounded(logWindow, mount, isMountLeftChar, isMountRightChar) {
			return fmt.Errorf("Ungrounded mount %q not present in log window", mount)
		}
	case models.ToolRetryUpload, models.ToolQuarantineUpload:
		fid := call.Arguments["file_id"].(string)
		if !containsBounded(logWindow, fid, isFileChar, isFileChar) {
			return fmt.Errorf("Ungrounded file_id %q not present in log window", fid)
		}
	}
	return nil
}

func containsBounded(haystack, needle string, leftForbidden, rightForbidden func(byte) bool) bool {
	if needle == "" {
		return false
	}
	offset := 0
	for {
		idx := strings.Index(haystack[offset:], needle)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(needle)
		leftOK := start == 0 || !leftForbidden(haystack[start-1])
		rightOK := end == len(haystack) || !rightForbidden(haystack[end])
		if leftOK && rightOK {
			return true
		}
		offset = start + 1
	}
}

func isServiceChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
}

func isFileChar(c byte) bool {
	return isServiceChar(c) || c == '.'
}

func isMountLeftChar(c byte) bool {
	return isFileChar(c) || c == '/'
}

func isMountRightChar(c byte) bool {
	return isFileChar(c)
}
