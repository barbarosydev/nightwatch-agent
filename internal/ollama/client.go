package ollama

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/barbarosydev/nightwatch-agent/internal/guardrails"
	"github.com/barbarosydev/nightwatch-agent/internal/models"
)

// ModelInfo describes an installed Ollama model tag.
type ModelInfo struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	Digest string `json:"digest"`
}

// RawPrediction holds the unvalidated model response and wall latency.
type RawPrediction struct {
	Model     string
	Calls     []guardrails.RawCall
	Content   string
	LatencyMS float64
}

// Predictor abstracts local inference for unit tests.
type Predictor interface {
	ModelName() string
	Predict(ctx context.Context, logWindow string) (RawPrediction, error)
}

// AssertLoopbackURL ensures inference traffic can never leave the local host.
func AssertLoopbackURL(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("empty Ollama host URL")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 32 {
			return "", fmt.Errorf("offline guard blocked malformed Ollama host %q", raw)
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("offline guard blocked invalid Ollama host %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("offline guard blocked scheme %q", u.Scheme)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("offline guard blocked unexpected components in Ollama host %q", raw)
	}
	host := strings.ToLower(u.Hostname())
	isLoopback := host == "localhost"
	if !isLoopback {
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil && ip.IsLoopback() {
			isLoopback = true
		}
	}
	if !isLoopback {
		return "", fmt.Errorf("offline guard blocked non-loopback Ollama host %q; only 127.0.0.1/localhost is allowed", raw)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// Client talks directly to loopback Ollama with zero hidden retries, zero proxies, and zero redirects.
type Client struct {
	baseURL string
	model   string
	http    *http.Client
}

// NewClient constructs a loopback-locked Ollama client.
func NewClient(host, model string) (*Client, error) {
	return NewClientWithTransport(host, model, &http.Transport{
		Proxy: nil, // ignore HTTP_PROXY / HTTPS_PROXY env vars
	})
}

// NewClientWithTransport constructs a loopback-locked client with a custom transport (for tests).
func NewClientWithTransport(host, model string, rt http.RoundTripper) (*Client, error) {
	safeURL, err := AssertLoopbackURL(host)
	if err != nil {
		return nil, err
	}
	if rt == nil {
		rt = &http.Transport{Proxy: nil}
	}
	return &Client{
		baseURL: safeURL,
		model:   model,
		http: &http.Client{
			Transport: rt,
			Timeout:   120 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return errors.New("offline guard blocked HTTP redirect")
			},
		},
	}, nil
}

// BaseURL returns the normalized loopback host URL.
func (c *Client) BaseURL() string { return c.baseURL }

// ModelName returns the active Ollama model tag.
func (c *Client) ModelName() string { return c.model }

// WithModel returns a shallow copy targeting a specific model tag.
func (c *Client) WithModel(model string) *Client {
	cp := *c
	cp.model = model
	return &cp
}

// ListModels queries GET /api/tags on local Ollama.
func (c *Client) ListModels(ctx context.Context) (map[string]ModelInfo, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.baseURL+"/api/tags", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ollama /api/tags HTTP %d", resp.StatusCode)
	}

	var decoded struct {
		Models []ModelInfo `json:"models"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&decoded); err != nil {
		return nil, fmt.Errorf("decode /api/tags: %w", err)
	}
	catalog := make(map[string]ModelInfo, len(decoded.Models))
	for _, m := range decoded.Models {
		if m.Name != "" {
			catalog[m.Name] = m
		}
	}
	return catalog, nil
}

// PickSpecialist selects the highest-accuracy installed Nightwatch specialist tag.
func PickSpecialist(catalog map[string]ModelInfo) (ModelInfo, bool) {
	for _, pref := range models.SpecialistPreference {
		for _, cand := range []string{pref, pref + ":latest"} {
			if info, ok := catalog[cand]; ok {
				return info, true
			}
		}
	}
	return ModelInfo{}, false
}

// MatchTag finds an exact or :latest match in the local Ollama catalog.
func MatchTag(catalog map[string]ModelInfo, tag string) (ModelInfo, bool) {
	for _, cand := range []string{tag, tag + ":latest"} {
		if info, ok := catalog[cand]; ok {
			return info, true
		}
	}
	return ModelInfo{}, false
}

type chatRequest struct {
	Model    string           `json:"model"`
	Messages []chatMessage    `json:"messages"`
	Tools    []map[string]any `json:"tools"`
	Stream   bool             `json:"stream"`
	Think    *bool            `json:"think,omitempty"`
	Options  map[string]any   `json:"options"`
}

type chatMessage struct {
	Role      string         `json:"role"`
	Content   string         `json:"content"`
	ToolCalls []chatToolCall `json:"tool_calls,omitempty"`
}

type chatToolCall struct {
	Function struct {
		Name      string `json:"name"`
		Arguments any    `json:"arguments"`
	} `json:"function"`
}

type chatResponse struct {
	Message chatMessage `json:"message"`
	Error   string      `json:"error,omitempty"`
}

// Predict executes a single-turn temperature=0.0 tool-calling request against local Ollama.
func (c *Client) Predict(ctx context.Context, logWindow string) (RawPrediction, error) {
	if c.model == "" {
		return RawPrediction{}, errors.New("no Ollama model selected")
	}
	lower := strings.ToLower(c.model)
	supportsThink := strings.Contains(lower, "gemma4") || strings.Contains(lower, "qwen3")

	payload := chatRequest{
		Model: c.model,
		Messages: []chatMessage{
			{Role: "system", Content: models.TaskDescription},
			{Role: "user", Content: logWindow},
		},
		Tools:  models.ToolSchemas(),
		Stream: false,
		Options: map[string]any{
			"temperature": 0.0,
			"num_predict": 1024,
		},
	}
	if supportsThink {
		f := false
		payload.Think = &f
	}

	start := time.Now()
	resp, status, err := c.postChat(ctx, payload)
	if err != nil && supportsThink && status == http.StatusBadRequest {
		// Older Ollama builds may not accept `think`; retry once without the toggle flag.
		payload.Think = nil
		resp, _, err = c.postChat(ctx, payload)
	}
	elapsed := float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		return RawPrediction{Model: c.model, LatencyMS: elapsed}, err
	}

	calls := make([]guardrails.RawCall, 0, len(resp.Message.ToolCalls))
	for _, tc := range resp.Message.ToolCalls {
		rc := guardrails.RawCall{
			Name:    tc.Function.Name,
			RawArgs: tc.Function.Arguments,
		}
		if m, ok := tc.Function.Arguments.(map[string]any); ok {
			rc.Arguments = m
		}
		calls = append(calls, rc)
	}

	return RawPrediction{
		Model:     c.model,
		Calls:     calls,
		Content:   resp.Message.Content,
		LatencyMS: elapsed,
	}, nil
}

func (c *Client) postChat(ctx context.Context, payload chatRequest) (chatResponse, int, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return chatResponse{}, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/chat", bytes.NewReader(body))
	if err != nil {
		return chatResponse{}, 0, err
	}
	req.Header.Set("Content-Type", "application/json")

	httpResp, err := c.http.Do(req)
	if err != nil {
		return chatResponse{}, 0, err
	}
	defer httpResp.Body.Close()

	rawBytes, err := io.ReadAll(io.LimitReader(httpResp.Body, 4<<20))
	if err != nil {
		return chatResponse{}, httpResp.StatusCode, err
	}
	var decoded chatResponse
	if err := json.Unmarshal(rawBytes, &decoded); err != nil {
		return chatResponse{}, httpResp.StatusCode, fmt.Errorf("ollama HTTP %d: decode response: %w", httpResp.StatusCode, err)
	}
	if httpResp.StatusCode != http.StatusOK {
		msg := decoded.Error
		if msg == "" {
			msg = string(rawBytes)
		}
		return decoded, httpResp.StatusCode, fmt.Errorf("ollama HTTP %d: %s", httpResp.StatusCode, strings.TrimSpace(msg))
	}
	return decoded, httpResp.StatusCode, nil
}
