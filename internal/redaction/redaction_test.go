package redaction

import (
	"strings"
	"testing"
)

func TestRedactTextScrubsAllCategories(t *testing.T) {
	raw := strings.Join([]string{
		"2026-11-27T14:10:02Z bay-04 ingest: vin=WBA3A5G59DNP26082 operator=lukas.meier@fleet-corp.de",
		"2026-11-27T14:10:03Z bay-04 sshd: Failed password for invalid user guest from 185.220.101.42 port 51822",
		"2026-11-27T14:10:04Z bay-04 api: Authorization: Bearer sk-example0123456789abcdef client=2001:db8::42",
		"2026-11-27T14:10:05Z bay-04 pager: oncall=+4915100000000 standalone VIN WVWZZZ1KZAW000117 /home/svc_ops",
	}, "\n")

	res := RedactText(raw)

	for _, leak := range []string{
		"WBA3A5G59DNP26082",
		"WVWZZZ1KZAW000117",
		"lukas.meier@fleet-corp.de",
		"185.220.101.42",
		"2001:db8::42",
		"sk-example0123456789abcdef",
		"+4915100000000",
		"guest",
		"svc_ops",
	} {
		if strings.Contains(res.Text, leak) {
			t.Fatalf("expected %q to be redacted, got:\n%s", leak, res.Text)
		}
	}

	// Ensure timestamps HH:MM:SS are NOT misclassified as IPv6!
	if !strings.Contains(res.Text, "14:10:02") {
		t.Fatalf("timestamp 14:10:02 was wrongly redacted:\n%s", res.Text)
	}

	for _, cat := range []string{"token", "email", "vin", "ip", "user", "phone"} {
		if res.Counts[cat] == 0 {
			t.Errorf("expected non-zero redaction count for %s, got %v", cat, res.Counts)
		}
	}
}

func TestRedactCleanTextLeavesCountsEmpty(t *testing.T) {
	res := RedactText("Nightwatch HOLD (bay-04): quarantine held (malware hit). Ref 7c1e09ab. 2 PII local, 0B logs.")
	if len(res.Counts) != 0 {
		t.Fatalf("expected 0 redactions on clean page template, got %v", res.Counts)
	}
}
