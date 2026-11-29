package audit

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/barbarosydev/nightwatch-agent/internal/models"
)

func TestMain(m *testing.M) {
	code := m.Run()
	_ = Shutdown()
	os.Exit(code)
}

func TestStoreHashChainReadOnlyQueryAndCSVExport(t *testing.T) {
	if EnsureLibPath() == "" {
		t.Skip("libchdb.so not installed; run task setup:chdb")
	}

	dir := t.TempDir()
	store, err := Open(dir)
	if err != nil {
		t.Fatalf("open audit store: %v", err)
	}
	defer store.Close()

	rec1 := &models.TriageRecord{
		IncidentID:      "inc-0001",
		Station:         "bay-04",
		Model:           "nightwatch-gemma4-e2b",
		Tool:            models.ToolFreeDisk,
		Lane:            models.LaneAuto,
		Paged:           false,
		LatencyMS:       198.4,
		PIICounts:       map[string]uint32{"vin": 1, "email": 1},
		LogSHA256:       strings.Repeat("a", 64),
		ProposedTool:    models.ToolFreeDisk,
		ProposedArgs:    map[string]any{"mount": "/var/spool/offload"},
		EffectiveArgs:   map[string]any{"mount": "/var/spool/offload"},
		PolicyReason:    "/var/spool/ is allowed to auto-clean",
		Effect:          "[SIMULATED] Cleared /var/spool/offload",
		ApprovalStatus:  models.ApprovalNotRequired,
		ExecutionStatus: models.ExecSimulated,
	}
	if err := store.RecordTriage(rec1); err != nil {
		t.Fatalf("record triage 1: %v", err)
	}

	rec2 := &models.TriageRecord{
		IncidentID:      "inc-0002",
		Station:         "bay-04",
		Model:           "nightwatch-gemma4-e2b",
		Tool:            models.ToolEscalate,
		Lane:            models.LaneNever,
		Paged:           true,
		LatencyMS:       189.1,
		PIICounts:       map[string]uint32{"ip": 1},
		LogSHA256:       strings.Repeat("b", 64),
		ProposedTool:    models.ToolRestartService,
		ProposedArgs:    map[string]any{"service": "sshd"},
		EffectiveArgs:   map[string]any{"severity": "high", "component": "sshd", "summary": "Blocked restart of sshd"},
		PolicyReason:    "Blocked: sshd is a protected service",
		Effect:          "[SIMULATED] Escalated sshd",
		ApprovalStatus:  models.ApprovalNotRequired,
		ExecutionStatus: models.ExecSimulated,
	}
	if err := store.RecordTriage(rec2); err != nil {
		t.Fatalf("record triage 2: %v", err)
	}
	if rec2.PrevHash != rec1.Hash {
		t.Fatalf("expected hash link %q -> %q", rec1.Hash, rec2.PrevHash)
	}

	// 1. Chain verifies intact
	chain, err := store.VerifyChain()
	if err != nil {
		t.Fatalf("verify chain: %v", err)
	}
	if !chain.OK || chain.Total != 2 || chain.Verified != 2 {
		t.Fatalf("expected 2/2 intact chain, got %+v", chain)
	}

	// 2. Documented website SQL query runs verbatim!
	rows, _, err := store.ReadOnlyQuery(`
		SELECT tool, count() AS n, countIf(paged) AS pages
		FROM triage
		WHERE ts > now() - INTERVAL 1 DAY
		GROUP BY tool
		ORDER BY n DESC
	`)
	if err != nil {
		t.Fatalf("documented SQL query failed: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 grouped rows, got %d (%v)", len(rows), rows)
	}

	// 3. Mutations and external table functions are rejected by ReadOnlyQuery
	for _, blocked := range []string{
		"DROP TABLE triage",
		"INSERT INTO triage VALUES ()",
		"SELECT * FROM url('http://169.254.169.254/latest/meta-data')",
		"SELECT * FROM file('/etc/passwd', 'LineAsString')",
	} {
		if _, _, err := store.ReadOnlyQuery(blocked); err == nil {
			t.Errorf("expected ReadOnlyQuery to block %q", blocked)
		}
	}

	// 4. Report summary and replay rows
	sum, err := store.ReportSummary(24 * time.Hour)
	if err != nil {
		t.Fatalf("report summary: %v", err)
	}
	if sum.Incidents != 2 || sum.AutoHandled != 1 || sum.Escalated != 1 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	replay, err := store.ListForReplay(24 * time.Hour)
	if err != nil || len(replay) != 2 {
		t.Fatalf("list for replay failed: err=%v len=%d", err, len(replay))
	}

	// 5. CSV export includes header + 2 rows
	csvBytes, err := store.ExportCSV(24 * time.Hour)
	if err != nil {
		t.Fatalf("export csv: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(csvBytes)), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], "incident_id") {
		t.Fatalf("unexpected CSV output:\n%s", string(csvBytes))
	}

	// 6. Tampering detection: mutate a row directly and verify VerifyChain catches it!
	store.mu.Lock()
	err = store.execUnlocked(`ALTER TABLE triage UPDATE tool = 'ignore' WHERE incident_id = 'inc-0002' SETTINGS mutations_sync = 1`)
	store.mu.Unlock()
	if err != nil {
		t.Fatalf("simulate tamper: %v", err)
	}
	broken, err := store.VerifyChain()
	if err != nil {
		t.Fatalf("verify tampered chain: %v", err)
	}
	if broken.OK || broken.FirstBrokenID != "inc-0002" {
		t.Fatalf("expected tamper detection on inc-0002, got %+v", broken)
	}
}
