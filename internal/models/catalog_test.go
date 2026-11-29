package models

import (
	"encoding/hex"
	"slices"
	"testing"
)

func TestPublishedTiersIntegrity(t *testing.T) {
	if len(PublishedTiers) != 4 {
		t.Fatalf("expected 4 published tiers, got %d", len(PublishedTiers))
	}
	seenTiers := map[string]bool{}
	seenTags := map[string]bool{}
	for _, tier := range PublishedTiers {
		if tier.Tier == "" || tier.Tag == "" || tier.AltTag == "" || tier.GGUFFile == "" || tier.Modelfile == "" {
			t.Fatalf("incomplete tier metadata: %+v", tier)
		}
		if seenTiers[tier.Tier] || seenTags[tier.Tag] {
			t.Fatalf("duplicate tier or tag: %+v", tier)
		}
		seenTiers[tier.Tier] = true
		seenTags[tier.Tag] = true

		if len(tier.SHA256) != 64 {
			t.Fatalf("tier %s SHA256 must be 64 hex chars, got %d", tier.Tier, len(tier.SHA256))
		}
		if _, err := hex.DecodeString(tier.SHA256); err != nil {
			t.Fatalf("tier %s invalid hex SHA256: %v", tier.Tier, err)
		}
		if !slices.Contains(SpecialistPreference, tier.Tag) {
			t.Fatalf("tier %s tag %q missing from SpecialistPreference", tier.Tier, tier.Tag)
		}
		if !slices.Contains(SpecialistPreference, tier.AltTag) {
			t.Fatalf("tier %s alt tag %q missing from SpecialistPreference", tier.Tier, tier.AltTag)
		}
	}
}

func TestTierForTag(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"default", "default"},
		{"nightwatch-gemma4-e2b", "default"},
		{"nightwatch-gemma4-e2b:latest", "default"},
		{"nightwatch-gemma4-e2b-r3-q5", "default"},
		{"nightwatch-qwen35-2b", "balanced"},
		{"nightwatch-qwen35-0.8b-r3-q8:latest", "small"},
		{"nightwatch-qwen3-0.6b", "tiny"},
	}
	for _, tc := range cases {
		got, ok := TierForTag(tc.in)
		if !ok || got.Tier != tc.want {
			t.Errorf("TierForTag(%q) = (%q, %v), want (%q, true)", tc.in, got.Tier, ok, tc.want)
		}
	}
	if _, ok := TierForTag("gemma4:12b"); ok {
		t.Error("expected unknown tag gemma4:12b not to match")
	}
}
