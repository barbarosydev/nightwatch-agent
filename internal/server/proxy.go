package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/barbarosydev/nightwatch-agent/internal/audit"
	"github.com/barbarosydev/nightwatch-agent/internal/ollama"
	"github.com/barbarosydev/nightwatch-agent/internal/vonage"
)

// ProxyClient talks over loopback HTTP to a running `nightwatch run` daemon when chDB is locked.
type ProxyClient struct {
	baseURL string
	http    *http.Client
}

// NewProxyClient constructs a loopback-only HTTP client for the local daemon console.
func NewProxyClient(baseURL string) (*ProxyClient, error) {
	safe, err := ollama.AssertLoopbackURL(baseURL)
	if err != nil {
		return nil, err
	}
	return &ProxyClient{
		baseURL: safe,
		http: &http.Client{
			Transport: &http.Transport{Proxy: nil},
			Timeout:   15 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return errors.New("redirects blocked on loopback proxy")
			},
		},
	}, nil
}

// Query executes read-only ClickHouse SQL via the running daemon.
func (p *ProxyClient) Query(ctx context.Context, sql string) ([]map[string]any, float64, error) {
	var resp struct {
		Rows      []map[string]any `json:"rows"`
		ElapsedMS float64          `json:"elapsed_ms"`
		Error     string           `json:"error"`
	}
	if err := p.postJSON(ctx, "/api/query", map[string]string{"sql": sql}, &resp); err != nil {
		return nil, 0, err
	}
	if resp.Error != "" {
		return nil, resp.ElapsedMS, errors.New(resp.Error)
	}
	return resp.Rows, resp.ElapsedMS, nil
}

// VerifyChain fetches SHA-256 chain verification from the running daemon.
func (p *ProxyClient) VerifyChain(ctx context.Context) (audit.ChainReport, error) {
	var rep audit.ChainReport
	err := p.getJSON(ctx, "/api/audit/verify", &rep)
	return rep, err
}

// ReplayRows fetches historical proposals from the running daemon for `policy test`.
func (p *ProxyClient) ReplayRows(ctx context.Context, since time.Duration) ([]audit.ReplayRow, error) {
	var resp struct {
		Rows []audit.ReplayRow `json:"rows"`
	}
	err := p.getJSON(ctx, "/api/policy/replay?since="+url.QueryEscape(since.String()), &resp)
	return resp.Rows, err
}

// ExportCSV fetches redacted CSV export from the running daemon.
func (p *ProxyClient) ExportCSV(ctx context.Context, since time.Duration) ([]byte, error) {
	u := p.baseURL + "/api/report/export?since=" + url.QueryEscape(since.String())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("daemon HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

// Outbox fetches the outbox snapshot from the running daemon.
func (p *ProxyClient) Outbox(ctx context.Context) (vonage.OutboxSnapshot, error) {
	var snap vonage.OutboxSnapshot
	err := p.getJSON(ctx, "/api/outbox", &snap)
	return snap, err
}

// FlushOutbox triggers immediate outbox flush on the running daemon.
func (p *ProxyClient) FlushOutbox(ctx context.Context) (int, error) {
	var resp struct {
		Sent int `json:"sent"`
	}
	err := p.postJSON(ctx, "/api/outbox/flush", map[string]any{}, &resp)
	return resp.Sent, err
}

// AckAlert acknowledges a pending BLOCK/CRITICAL alert by 8-char ref on the running daemon.
func (p *ProxyClient) AckAlert(ctx context.Context, ref string) (string, error) {
	var resp struct {
		IncidentID string `json:"incident_id"`
		Error      string `json:"error"`
	}
	if err := p.postJSON(ctx, "/api/page/ack", map[string]string{"ref": ref, "channel": "cli"}, &resp); err != nil {
		return "", err
	}
	if resp.Error != "" {
		return "", errors.New(resp.Error)
	}
	return resp.IncidentID, nil
}

func (p *ProxyClient) getJSON(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.baseURL+path, nil)
	if err != nil {
		return err
	}
	resp, err := p.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("daemon HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return json.Unmarshal(body, out)
}

func (p *ProxyClient) postJSON(ctx context.Context, path string, in any, out any) error {
	payload, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+path, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errObj struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &errObj) == nil && errObj.Error != "" {
			return errors.New(errObj.Error)
		}
		return fmt.Errorf("daemon HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(body, out)
}
