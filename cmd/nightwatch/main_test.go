package main

import (
	"strings"
	"testing"

	"github.com/barbarosydev/nightwatch-agent/internal/models"
	"github.com/barbarosydev/nightwatch-agent/internal/ollama"
)

func TestSanitizeOllamaHostForDisplayRedactsCredentials(t *testing.T) {
	got := sanitizeOllamaHostForDisplay("http://alice:super-secret@127.0.0.1:11434/path?token=xyz")
	if strings.Contains(got, "alice") || strings.Contains(got, "super-secret") || strings.Contains(got, "token") {
		t.Fatalf("credentials leaked in sanitized host: %q", got)
	}
	if got != "http://127.0.0.1:11434" {
		t.Fatalf("unexpected sanitized host: %q", got)
	}

	if got := sanitizeOllamaHostForDisplay("not a valid url \x00"); got != "[invalid OLLAMA_HOST]" {
		t.Fatalf("expected [invalid OLLAMA_HOST], got %q", got)
	}
}

func TestMatchTierInCatalogHandlesLegacySpecialists(t *testing.T) {
	cat := map[string]ollama.ModelInfo{
		"nightwatch-gemma4-e2b-r3-q4:latest": {Name: "nightwatch-gemma4-e2b-r3-q4:latest"},
		"nightwatch-qwen35-2b-r3-q8:latest":  {Name: "nightwatch-qwen35-2b-r3-q8:latest"},
	}

	gemmaTier, ok := models.TierForTag("default")
	if !ok {
		t.Fatal("default tier missing")
	}
	info, found := matchTierInCatalog(cat, gemmaTier)
	if !found || info.Name != "nightwatch-gemma4-e2b-r3-q4:latest" {
		t.Fatalf("expected legacy r3-q4 tag to match default tier, got (%+v, %v)", info, found)
	}

	qwenTier, ok := models.TierForTag("balanced")
	if !ok {
		t.Fatal("balanced tier missing")
	}
	info, found = matchTierInCatalog(cat, qwenTier)
	if !found || info.Name != "nightwatch-qwen35-2b-r3-q8:latest" {
		t.Fatalf("expected legacy r3-q8 tag to match balanced tier, got (%+v, %v)", info, found)
	}

	smallTier, ok := models.TierForTag("small")
	if !ok {
		t.Fatal("small tier missing")
	}
	if _, found := matchTierInCatalog(cat, smallTier); found {
		t.Fatal("expected small tier not to match unrelated catalog tags")
	}
}
