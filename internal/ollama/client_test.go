package ollama

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResponse(status int, v any) *http.Response {
	b, _ := json.Marshal(v)
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(b)),
	}
}

func TestAssertLoopbackRejectsRemoteHosts(t *testing.T) {
	for _, bad := range []string{
		"http://192.168.1.5:11434",
		"https://ollama.example.com",
		"http://127.0.0.1:11434/api",
		"http://user:pass@127.0.0.1:11434",
		"ftp://127.0.0.1:11434",
	} {
		if _, err := AssertLoopbackURL(bad); err == nil {
			t.Errorf("expected loopback guard to reject %q", bad)
		}
	}
	for _, good := range []string{
		"http://127.0.0.1:11434",
		"http://localhost:11434",
		"http://[::1]:11434",
	} {
		if _, err := AssertLoopbackURL(good); err != nil {
			t.Errorf("expected loopback guard to accept %q, got %v", good, err)
		}
	}
}

func TestPickSpecialistAndPredict(t *testing.T) {
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/api/tags":
			return jsonResponse(http.StatusOK, map[string]any{
				"models": []map[string]any{
					{"name": "nightwatch-qwen3-0.6b-r3-q8:latest", "size": 640000000},
					{"name": "nightwatch-gemma4-e2b-r3-q5:latest", "size": 3715000000},
				},
			}), nil
		case "/api/chat":
			return jsonResponse(http.StatusOK, map[string]any{
				"message": map[string]any{
					"role": "assistant",
					"tool_calls": []map[string]any{
						{
							"function": map[string]any{
								"name":      "free_disk",
								"arguments": map[string]any{"mount": "/var/spool/offload"},
							},
						},
					},
				},
			}), nil
		default:
			return jsonResponse(http.StatusNotFound, map[string]any{"error": "not found"}), nil
		}
	})

	client, err := NewClientWithTransport("http://127.0.0.1:11434", "", rt)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	catalog, err := client.ListModels(context.Background())
	if err != nil {
		t.Fatalf("list models: %v", err)
	}
	best, ok := PickSpecialist(catalog)
	if !ok || best.Name != "nightwatch-gemma4-e2b-r3-q5:latest" {
		t.Fatalf("expected gemma4 r3 specialist, got %+v ok=%v", best, ok)
	}

	pred, err := client.WithModel(best.Name).Predict(context.Background(), "WARN /var/spool/offload at 99%")
	if err != nil {
		t.Fatalf("predict: %v", err)
	}
	if len(pred.Calls) != 1 || pred.Calls[0].Name != "free_disk" {
		t.Fatalf("unexpected prediction: %+v", pred)
	}
}
