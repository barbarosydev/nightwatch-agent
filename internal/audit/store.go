package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chdb-io/chdb-go/v2/chdb"
	chdbpurego "github.com/chdb-io/chdb-go/v2/chdb-purego"

	"github.com/barbarosydev/nightwatch-agent/internal/config"
	"github.com/barbarosydev/nightwatch-agent/internal/models"
	"github.com/barbarosydev/nightwatch-agent/internal/redaction"
)

const clickhouseTimeLayout = "2006-01-02 15:04:05.000"

var (
	// Block ClickHouse external/filesystem table functions in user-supplied read-only SQL.
	forbiddenTableFuncRe = regexp.MustCompile(`(?i)\b(?:url|remote|remoteSecure|s3|s3Cluster|gcs|hdfs|azureBlobStorage|file|mysql|postgresql|mongodb|redis|jdbc|odbc|sqlite|input|executable|executablePool|cluster|clusterAllReplicas|dictionary|view)\s*\(`)
)

// Store wraps a thread-safe embedded ClickHouse (chdb-go/v2) session with hash-chained audit tables.
type Store struct {
	mu       sync.Mutex
	path     string
	sess     *chdb.Session
	lastHash string
	lastTS   time.Time
}

// ChainReport summarizes SHA-256 hash chain verification across the triage table.
type ChainReport struct {
	OK            bool   `json:"ok"`
	Total         int    `json:"total"`
	Verified      int    `json:"verified"`
	FirstDate     string `json:"first_date,omitempty"`
	FirstBrokenID string `json:"first_broken_id,omitempty"`
	FirstBrokenAt int    `json:"first_broken_at,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// ReplayRow holds minimal redacted fields needed for `nightwatch policy test`.
type ReplayRow struct {
	IncidentID   string         `json:"incident_id"`
	TimestampUTC string         `json:"ts"`
	Station      string         `json:"station"`
	ProposedTool string         `json:"proposed_tool"`
	ProposedArgs map[string]any `json:"proposed_args"`
	RecordedTool string         `json:"tool"`
	RecordedLane string         `json:"lane"`
}

// ToolCount pairs a tool name with its count for report bar charts.
type ToolCount struct {
	Tool  string `json:"tool"`
	Count int    `json:"count"`
}

// Summary powers the Reports dashboard and morning summary.
type Summary struct {
	Incidents   int               `json:"incidents"`
	AutoHandled int               `json:"auto_handled"`
	AskedHuman  int               `json:"asked_human"`
	Escalated   int               `json:"escalated"`
	ByTool      []ToolCount       `json:"by_tool"`
	PIITotals   map[string]uint64 `json:"pii_totals"`
	Chain       ChainReport       `json:"chain"`
}

// OutboxRow is one append-only state transition in the ClickHouse outbox table.
type OutboxRow struct {
	MessageID  string `json:"message_id"`
	IncidentID string `json:"incident_id"`
	RecordedAt string `json:"recorded_at"`
	Kind       string `json:"kind"`
	Channel    string `json:"channel"`
	Status     string `json:"status"`
	Text       string `json:"text"`
	Attempts   uint32 `json:"attempts"`
	ProviderID string `json:"provider_id"`
	Error      string `json:"error"`
}

// OutboxStateRow is the latest aggregated view of a message in the outbox.
type OutboxStateRow struct {
	MessageID  string `json:"message_id"`
	IncidentID string `json:"incident_id"`
	Kind       string `json:"kind"`
	Channel    string `json:"channel"`
	Status     string `json:"status"`
	Text       string `json:"text"`
	Attempts   uint32 `json:"attempts"`
	ProviderID string `json:"provider_id"`
	Error      string `json:"error"`
	CreatedAt  string `json:"created_at"`
	UpdatedAt  string `json:"updated_at"`
	AttemptAt  string `json:"attempt_at"`
}

// ApprovalRow records an approval or acknowledgment decision.
type ApprovalRow struct {
	IncidentID string `json:"incident_id"`
	DecidedAt  string `json:"decided_at"`
	Status     string `json:"status"`
	Channel    string `json:"channel"`
}

// EnsureLibPath configures CHDB_LIB_PATH automatically from known local install locations.
func EnsureLibPath() string {
	if p := config.ResolveLibChdbPath(); p != "" {
		_ = os.Setenv(chdbpurego.LibPathEnv, p)
		return p
	}
	return os.Getenv(chdbpurego.LibPathEnv)
}

// EngineVersion returns the loaded libchdb version string.
func EngineVersion() (string, error) {
	EnsureLibPath()
	return chdb.EngineVersion()
}

// Shutdown cleanly stops chDB background threads before process exit (required under -race).
func Shutdown() error {
	return chdb.Shutdown()
}

// IsLockError reports whether err indicates another process holds the chDB directory lock.
func IsLockError(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "code: 76") ||
		strings.Contains(low, "cannot lock") ||
		strings.Contains(low, "lock file") ||
		strings.Contains(low, "locked") ||
		strings.Contains(low, "could not create a chdb connection")
}

// Open initializes or opens the embedded ClickHouse database at dbPath (empty => temp in-memory session).
func Open(dbPath string) (*Store, error) {
	EnsureLibPath()
	if dbPath != "" {
		if err := os.MkdirAll(dbPath, 0o755); err != nil {
			return nil, fmt.Errorf("create audit dir %s: %w", dbPath, err)
		}
	}

	var (
		sess *chdb.Session
		err  error
	)
	if dbPath == "" {
		sess, err = chdb.NewSession()
	} else {
		sess, err = chdb.NewSession(dbPath)
	}
	if err != nil {
		return nil, fmt.Errorf("open chdb session (%s): %w", dbPath, err)
	}

	s := &Store{
		path: dbPath,
		sess: sess,
	}
	if err := s.initSchema(); err != nil {
		sess.Close()
		return nil, err
	}
	if err := s.seedChainHead(); err != nil {
		sess.Close()
		return nil, err
	}
	return s, nil
}

// Path returns the configured database path.
func (s *Store) Path() string { return s.path }

// Close releases the underlying chDB session.
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sess != nil {
		s.sess.Close()
		s.sess = nil
	}
}

func (s *Store) execUnlocked(sql string) error {
	res, err := s.sess.Query(sql, "TabSeparated")
	if err != nil {
		return err
	}
	if res != nil {
		defer res.Free()
		if qerr := res.Error(); qerr != nil {
			return qerr
		}
	}
	return nil
}

func (s *Store) queryUnlocked(sql, format string) (string, error) {
	res, err := s.sess.Query(sql, format)
	if err != nil {
		return "", err
	}
	if res == nil {
		return "", nil
	}
	defer res.Free()
	if qerr := res.Error(); qerr != nil {
		return "", qerr
	}
	return res.String(), nil
}

func (s *Store) initSchema() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	ddls := []string{
		`CREATE TABLE IF NOT EXISTS triage (
			ts DateTime64(3, 'UTC'),
			incident_id String,
			station LowCardinality(String),
			model LowCardinality(String),
			tool LowCardinality(String),
			lane LowCardinality(String),
			paged UInt8,
			latency_ms Float64,
			pii_counts Map(LowCardinality(String), UInt32) DEFAULT map(),
			log_sha256 String,
			proposed_tool LowCardinality(String),
			proposed_args String,
			effective_args String,
			policy_reason String,
			effect String,
			approval_status LowCardinality(String),
			execution_status LowCardinality(String),
			validation_error String,
			prev_hash String,
			hash String
		) ENGINE = MergeTree()
		PARTITION BY toYYYYMM(ts)
		ORDER BY (ts, incident_id)`,

		`CREATE TABLE IF NOT EXISTS triage_rollups_hourly (
			hour_bucket DateTime('UTC'),
			station LowCardinality(String),
			tool LowCardinality(String),
			lane LowCardinality(String),
			events_state AggregateFunction(count),
			paged_state AggregateFunction(sum, UInt8),
			latency_q_state AggregateFunction(quantiles(0.5, 0.95), Float64),
			pii_map_state AggregateFunction(sumMap, Map(LowCardinality(String), UInt32))
		) ENGINE = AggregatingMergeTree()
		ORDER BY (hour_bucket, station, tool, lane)
		TTL hour_bucket + INTERVAL 90 DAY`,

		`CREATE MATERIALIZED VIEW IF NOT EXISTS mv_triage_rollups_hourly
		TO triage_rollups_hourly
		AS SELECT
			toStartOfHour(ts) AS hour_bucket,
			station,
			tool,
			lane,
			countState() AS events_state,
			sumState(paged) AS paged_state,
			quantilesState(0.5, 0.95)(latency_ms) AS latency_q_state,
			sumMapState(pii_counts) AS pii_map_state
		FROM triage
		GROUP BY hour_bucket, station, tool, lane`,

		`CREATE TABLE IF NOT EXISTS approvals (
			incident_id String,
			decided_at DateTime64(3, 'UTC'),
			status LowCardinality(String),
			channel LowCardinality(String),
			hash String
		) ENGINE = MergeTree()
		ORDER BY (incident_id, decided_at)`,

		`CREATE TABLE IF NOT EXISTS outbox (
			message_id String,
			incident_id String,
			recorded_at DateTime64(3, 'UTC'),
			kind LowCardinality(String),
			channel LowCardinality(String),
			status LowCardinality(String),
			text String,
			attempts UInt32,
			provider_id String,
			error String,
			hash String
		) ENGINE = MergeTree()
		ORDER BY (message_id, recorded_at)`,
	}

	for _, ddl := range ddls {
		if err := s.execUnlocked(ddl); err != nil {
			return fmt.Errorf("init audit schema: %w", err)
		}
	}
	return nil
}

func (s *Store) seedChainHead() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := s.queryUnlocked(
		`SELECT hash, toString(ts) AS ts_str FROM triage ORDER BY ts DESC, incident_id DESC LIMIT 1`,
		"JSONEachRow",
	)
	if err != nil {
		return err
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var row struct {
		Hash  string `json:"hash"`
		TSStr string `json:"ts_str"`
	}
	if err := json.Unmarshal([]byte(raw), &row); err == nil {
		s.lastHash = row.Hash
		if parsed, perr := time.Parse(clickhouseTimeLayout, row.TSStr); perr == nil {
			s.lastTS = parsed.UTC()
		}
	}
	return nil
}

func (s *Store) nextTimestampUnlocked(hint string) string {
	t := time.Now().UTC().Truncate(time.Millisecond)
	if hint != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, hint); err == nil {
			t = parsed.UTC().Truncate(time.Millisecond)
		} else if parsed, err := time.Parse(clickhouseTimeLayout, hint); err == nil {
			t = parsed.UTC().Truncate(time.Millisecond)
		}
	}
	// Guarantee strictly monotonic millisecond timestamps for deterministic chain order.
	if !s.lastTS.IsZero() && !t.After(s.lastTS) {
		t = s.lastTS.Add(time.Millisecond)
	}
	s.lastTS = t
	return t.Format(clickhouseTimeLayout)
}

func canonicalPIIMap(m map[string]uint32) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k, v := range m {
		if v > 0 {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s:%d", k, m[k]))
	}
	return strings.Join(parts, ",")
}

func computeTriageHash(
	prevHash, ts, incidentID, station, model, logSHA,
	proposedTool, proposedArgsJSON, tool, effectiveArgsJSON,
	lane string, paged uint8, piiCanonical string,
) string {
	material := strings.Join([]string{
		prevHash,
		ts,
		incidentID,
		station,
		model,
		logSHA,
		proposedTool,
		proposedArgsJSON,
		tool,
		effectiveArgsJSON,
		lane,
		strconv.Itoa(int(paged)),
		piiCanonical,
	}, "|")
	sum := sha256.Sum256([]byte(material))
	return hex.EncodeToString(sum[:])
}

func computeSimpleHash(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])
}

func (s *Store) insertJSONRowUnlocked(table string, row any) error {
	var prefix string
	switch table {
	case "triage":
		prefix = "INSERT INTO triage FORMAT JSONEachRow\n"
	case "approvals":
		prefix = "INSERT INTO approvals FORMAT JSONEachRow\n"
	case "outbox":
		prefix = "INSERT INTO outbox FORMAT JSONEachRow\n"
	default:
		return fmt.Errorf("refusing insert into non-allowlisted table %q", table)
	}
	payload, err := json.Marshal(row)
	if err != nil {
		return err
	}
	if bytesContainsNewline(payload) {
		return errors.New("JSONEachRow payload must be single-line")
	}
	var sb strings.Builder
	sb.Grow(len(prefix) + len(payload) + 1)
	sb.WriteString(prefix)
	sb.Write(payload)
	sb.WriteByte('\n')
	return s.execUnlocked(sb.String())
}

func buildSQL(parts ...string) string {
	var sb strings.Builder
	for _, p := range parts {
		sb.WriteString(p)
	}
	return sb.String()
}

func cutoffMillis(t time.Time) string {
	return strconv.FormatInt(t.UTC().UnixMilli(), 10)
}

func bytesContainsNewline(b []byte) bool {
	for _, c := range b {
		if c == '\n' || c == '\r' {
			return true
		}
	}
	return false
}

// RecordTriage appends a hash-chained redacted incident record into ClickHouse.
func (s *Store) RecordTriage(rec *models.TriageRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	ts := s.nextTimestampUnlocked(rec.TimestampUTC)
	rec.TimestampUTC = ts

	proposedBytes, err := json.Marshal(rec.ProposedArgs)
	if err != nil {
		proposedBytes = []byte("{}")
	}
	effectiveBytes, err := json.Marshal(rec.EffectiveArgs)
	if err != nil {
		effectiveBytes = []byte("{}")
	}

	piiClean := make(map[string]uint32, len(rec.PIICounts))
	for k, v := range rec.PIICounts {
		if v > 0 {
			piiClean[k] = v
		}
	}
	var paged uint8
	if rec.Paged {
		paged = 1
	}

	safeEffect := redaction.RedactText(rec.Effect).Text
	safeReason := redaction.RedactText(rec.PolicyReason).Text
	safeValErr := redaction.RedactText(rec.ValidationError).Text
	rec.Effect = safeEffect
	rec.PolicyReason = safeReason
	rec.ValidationError = safeValErr

	prevHash := s.lastHash
	entryHash := computeTriageHash(
		prevHash,
		ts,
		rec.IncidentID,
		rec.Station,
		rec.Model,
		rec.LogSHA256,
		string(rec.ProposedTool),
		string(proposedBytes),
		string(rec.Tool),
		string(effectiveBytes),
		string(rec.Lane),
		paged,
		canonicalPIIMap(piiClean),
	)
	rec.PrevHash = prevHash
	rec.Hash = entryHash

	row := map[string]any{
		"ts":               ts,
		"incident_id":      rec.IncidentID,
		"station":          rec.Station,
		"model":            rec.Model,
		"tool":             string(rec.Tool),
		"lane":             string(rec.Lane),
		"paged":            paged,
		"latency_ms":       rec.LatencyMS,
		"pii_counts":       piiClean,
		"log_sha256":       rec.LogSHA256,
		"proposed_tool":    string(rec.ProposedTool),
		"proposed_args":    string(proposedBytes),
		"effective_args":   string(effectiveBytes),
		"policy_reason":    safeReason,
		"effect":           safeEffect,
		"approval_status":  string(rec.ApprovalStatus),
		"execution_status": string(rec.ExecutionStatus),
		"validation_error": safeValErr,
		"prev_hash":        prevHash,
		"hash":             entryHash,
	}

	if err := s.insertJSONRowUnlocked("triage", row); err != nil {
		return err
	}
	s.lastHash = entryHash
	return nil
}

// RecordApproval appends an immutable approval or acknowledgment event.
func (s *Store) RecordApproval(incidentID, status, channel string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ts := time.Now().UTC().Truncate(time.Millisecond).Format(clickhouseTimeLayout)
	h := computeSimpleHash(incidentID, ts, status, channel)
	return s.insertJSONRowUnlocked("approvals", map[string]any{
		"incident_id": incidentID,
		"decided_at":  ts,
		"status":      status,
		"channel":     channel,
		"hash":        h,
	})
}

// RecordOutbox appends an immutable outbox delivery transition row.
func (s *Store) RecordOutbox(row OutboxRow) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ts := row.RecordedAt
	if ts == "" {
		ts = time.Now().UTC().Truncate(time.Millisecond).Format(clickhouseTimeLayout)
	}
	if parsed, err := time.Parse(time.RFC3339Nano, ts); err == nil {
		ts = parsed.UTC().Truncate(time.Millisecond).Format(clickhouseTimeLayout)
	}
	h := computeSimpleHash(
		row.MessageID, row.IncidentID, ts, row.Kind, row.Channel, row.Status,
		row.Text, strconv.FormatUint(uint64(row.Attempts), 10), row.ProviderID, row.Error,
	)
	return s.insertJSONRowUnlocked("outbox", map[string]any{
		"message_id":  row.MessageID,
		"incident_id": row.IncidentID,
		"recorded_at": ts,
		"kind":        row.Kind,
		"channel":     row.Channel,
		"status":      row.Status,
		"text":        row.Text,
		"attempts":    row.Attempts,
		"provider_id": row.ProviderID,
		"error":       row.Error,
		"hash":        h,
	})
}

// OutboxState returns the latest state per outbox message since `since` (plus any queued/sending backlog).
func (s *Store) OutboxState(since time.Time) ([]OutboxStateRow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sinceMS := cutoffMillis(since)
	sql := buildSQL(`
		SELECT
			message_id,
			argMax(incident_id, recorded_at) AS incident_id,
			argMax(kind, recorded_at) AS kind,
			argMax(channel, recorded_at) AS channel,
			argMax(status, recorded_at) AS status,
			argMax(text, recorded_at) AS text,
			max(attempts) AS attempts,
			argMax(provider_id, recorded_at) AS provider_id,
			argMax(error, recorded_at) AS error,
			toString(min(recorded_at)) AS created_at,
			toString(max(recorded_at)) AS updated_at,
			toString(maxIf(recorded_at, status = 'sending')) AS attempt_at
		FROM outbox
		GROUP BY message_id
		HAVING min(recorded_at) >= fromUnixTimestamp64Milli(`, sinceMS, `, 'UTC')
			OR max(recorded_at) >= fromUnixTimestamp64Milli(`, sinceMS, `, 'UTC')
			OR status IN ('queued', 'sending')
		ORDER BY min(recorded_at) ASC
	`)

	raw, err := s.queryUnlocked(sql, "JSONEachRow")
	if err != nil {
		return nil, err
	}
	return decodeJSONLines[OutboxStateRow](raw)
}

// RecentTriage returns the newest `limit` triage records joined with latest approval state.
func (s *Store) RecentTriage(limit int) ([]map[string]any, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sql := buildSQL(`
		WITH recent AS (
			SELECT
				toString(ts) AS ts,
				incident_id,
				station,
				model,
				tool,
				lane,
				paged,
				latency_ms,
				pii_counts,
				log_sha256,
				proposed_tool,
				proposed_args,
				effective_args,
				policy_reason,
				effect,
				approval_status,
				execution_status,
				validation_error,
				hash
			FROM triage
			ORDER BY ts DESC, incident_id DESC
			LIMIT `, strconv.Itoa(limit), `
		)
		SELECT
			t.ts AS ts,
			t.incident_id AS incident_id,
			t.station AS station,
			t.model AS model,
			t.tool AS tool,
			t.lane AS lane,
			t.paged AS paged,
			t.latency_ms AS latency_ms,
			t.pii_counts AS pii_counts,
			t.log_sha256 AS log_sha256,
			t.proposed_tool AS proposed_tool,
			t.proposed_args AS proposed_args,
			t.effective_args AS effective_args,
			t.policy_reason AS policy_reason,
			t.effect AS effect,
			if(a.latest_status != '', a.latest_status, t.approval_status) AS approval_status,
			a.latest_channel AS approval_channel,
			t.execution_status AS execution_status,
			t.validation_error AS validation_error,
			t.hash AS hash
		FROM recent AS t
		LEFT JOIN (
			SELECT
				incident_id,
				argMax(status, decided_at) AS latest_status,
				argMax(channel, decided_at) AS latest_channel
			FROM approvals
			GROUP BY incident_id
		) AS a ON t.incident_id = a.incident_id
		ORDER BY t.ts DESC, t.incident_id DESC
	`)
	raw, err := s.queryUnlocked(sql, "JSONEachRow")
	if err != nil {
		return nil, err
	}
	return decodeJSONLines[map[string]any](raw)
}

// VerifyChain validates the entire SHA-256 hash chain over `triage`.
func (s *Store) VerifyChain() (ChainReport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := s.queryUnlocked(`
		SELECT
			toString(ts) AS ts,
			incident_id,
			station,
			model,
			log_sha256,
			proposed_tool,
			proposed_args,
			tool,
			effective_args,
			lane,
			paged,
			pii_counts,
			prev_hash,
			hash
		FROM triage
		ORDER BY ts ASC, incident_id ASC
	`, "JSONEachRow")
	if err != nil {
		return ChainReport{}, err
	}

	type chainRow struct {
		TS            string            `json:"ts"`
		IncidentID    string            `json:"incident_id"`
		Station       string            `json:"station"`
		Model         string            `json:"model"`
		LogSHA256     string            `json:"log_sha256"`
		ProposedTool  string            `json:"proposed_tool"`
		ProposedArgs  string            `json:"proposed_args"`
		Tool          string            `json:"tool"`
		EffectiveArgs string            `json:"effective_args"`
		Lane          string            `json:"lane"`
		Paged         uint8             `json:"paged"`
		PIICounts     map[string]uint32 `json:"pii_counts"`
		PrevHash      string            `json:"prev_hash"`
		Hash          string            `json:"hash"`
	}

	rows, err := decodeJSONLines[chainRow](raw)
	if err != nil {
		return ChainReport{}, err
	}
	report := ChainReport{
		OK:    true,
		Total: len(rows),
	}
	if len(rows) == 0 {
		return report, nil
	}
	if len(rows[0].TS) >= 10 {
		report.FirstDate = rows[0].TS[:10]
	}

	expectedPrev := ""
	for i, r := range rows {
		if r.PrevHash != expectedPrev {
			report.OK = false
			report.FirstBrokenID = r.IncidentID
			report.FirstBrokenAt = i + 1
			report.Reason = fmt.Sprintf("prev_hash mismatch at record %d (%s)", i+1, r.IncidentID)
			return report, nil
		}
		recomputed := computeTriageHash(
			r.PrevHash,
			r.TS,
			r.IncidentID,
			r.Station,
			r.Model,
			r.LogSHA256,
			r.ProposedTool,
			r.ProposedArgs,
			r.Tool,
			r.EffectiveArgs,
			r.Lane,
			r.Paged,
			canonicalPIIMap(r.PIICounts),
		)
		if r.Hash != recomputed {
			report.OK = false
			report.FirstBrokenID = r.IncidentID
			report.FirstBrokenAt = i + 1
			report.Reason = fmt.Sprintf("content digest mismatch at record %d (%s)", i+1, r.IncidentID)
			return report, nil
		}
		report.Verified++
		expectedPrev = r.Hash
	}
	return report, nil
}

// ReadOnlyQuery validates via ClickHouse's own parser that sql is strictly read-only
// and blocks external/filesystem table functions before executing.
func (s *Store) ReadOnlyQuery(sql string) ([]map[string]any, float64, error) {
	trimmed := strings.TrimSpace(sql)
	if trimmed == "" {
		return nil, 0, errors.New("empty SQL query")
	}
	if forbiddenTableFuncRe.MatchString(trimmed) {
		return nil, 0, errors.New("blocked external or filesystem table function in read-only query")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	analysis, err := s.sess.ClassifyQuery(trimmed, "")
	if err != nil {
		return nil, 0, fmt.Errorf("classify query: %w", err)
	}
	if analysis.StatementCount != 1 {
		return nil, 0, fmt.Errorf("expected exactly 1 SQL statement, got %d", analysis.StatementCount)
	}
	if analysis.Class != chdbpurego.QueryReadOnly {
		return nil, 0, fmt.Errorf("only read-only SELECT/SHOW/DESCRIBE queries are allowed (got %s)", analysis.Class)
	}
	if analysis.HasSecrets {
		return nil, 0, errors.New("blocked query containing credential literals")
	}

	start := time.Now()
	raw, err := s.queryUnlocked(trimmed, "JSONEachRow")
	elapsed := float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		return nil, elapsed, err
	}
	rows, err := decodeJSONLines[map[string]any](raw)
	return rows, elapsed, err
}

// ExportCSV exports redacted triage rows from the past `since` duration in CSVWithNames format.
func (s *Store) ExportCSV(since time.Duration) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var whereClause string
	if since > 0 {
		whereClause = buildSQL("WHERE t.ts >= fromUnixTimestamp64Milli(", cutoffMillis(time.Now().UTC().Add(-since)), ", 'UTC')")
	}

	sql := buildSQL(`
		SELECT
			toString(t.ts) AS ts_utc,
			t.incident_id AS incident_id,
			t.station AS station,
			t.model AS model,
			t.tool AS tool,
			t.lane AS lane,
			t.paged AS paged,
			t.latency_ms AS latency_ms,
			t.pii_counts AS pii_counts,
			t.log_sha256 AS log_sha256,
			t.proposed_tool AS proposed_tool,
			t.effective_args AS effective_args,
			t.policy_reason AS policy_reason,
			t.effect AS effect,
			t.prev_hash AS prev_hash,
			t.hash AS hash
		FROM triage AS t
		`, whereClause, `
		ORDER BY t.ts ASC, t.incident_id ASC
	`)

	raw, err := s.queryUnlocked(sql, "CSVWithNames")
	if err != nil {
		return nil, err
	}
	return []byte(raw), nil
}

// ListForReplay returns redacted proposed tool calls from the past `since` duration for `policy test`.
func (s *Store) ListForReplay(since time.Duration) ([]ReplayRow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var whereClause string
	if since > 0 {
		whereClause = buildSQL("WHERE t.ts >= fromUnixTimestamp64Milli(", cutoffMillis(time.Now().UTC().Add(-since)), ", 'UTC')")
	}
	sql := buildSQL(`
		SELECT
			t.incident_id AS incident_id,
			toString(t.ts) AS ts_utc,
			t.station AS station,
			t.proposed_tool AS proposed_tool,
			t.proposed_args AS proposed_args,
			t.tool AS tool,
			t.lane AS lane
		FROM triage AS t
		`, whereClause, `
		ORDER BY t.ts ASC, t.incident_id ASC
	`)

	raw, err := s.queryUnlocked(sql, "JSONEachRow")
	if err != nil {
		return nil, err
	}
	type rawRow struct {
		IncidentID   string `json:"incident_id"`
		TS           string `json:"ts_utc"`
		Station      string `json:"station"`
		ProposedTool string `json:"proposed_tool"`
		ProposedArgs string `json:"proposed_args"`
		Tool         string `json:"tool"`
		Lane         string `json:"lane"`
	}
	parsed, err := decodeJSONLines[rawRow](raw)
	if err != nil {
		return nil, err
	}
	out := make([]ReplayRow, 0, len(parsed))
	for _, r := range parsed {
		args := map[string]any{}
		if r.ProposedArgs != "" {
			_ = json.Unmarshal([]byte(r.ProposedArgs), &args)
		}
		out = append(out, ReplayRow{
			IncidentID:   r.IncidentID,
			TimestampUTC: r.TS,
			Station:      r.Station,
			ProposedTool: r.ProposedTool,
			ProposedArgs: args,
			RecordedTool: r.Tool,
			RecordedLane: r.Lane,
		})
	}
	return out, nil
}

// ReportSummary aggregates the last `since` window for the Reports tab.
func (s *Store) ReportSummary(since time.Duration) (Summary, error) {
	if since <= 0 {
		since = 24 * time.Hour
	}
	cutoffMS := cutoffMillis(time.Now().UTC().Add(-since))

	s.mu.Lock()
	kpiRaw, err := s.queryUnlocked(buildSQL(`
		SELECT
			count() AS total,
			countIf(lane = 'AUTO' AND tool != 'escalate') AS auto_handled,
			countIf(lane = 'ASK') AS asked_human,
			countIf(lane = 'NEVER' OR tool = 'escalate') AS escalated
		FROM triage
		WHERE ts >= fromUnixTimestamp64Milli(`, cutoffMS, `, 'UTC')
	`), "JSONEachRow")
	if err != nil {
		s.mu.Unlock()
		return Summary{}, err
	}

	toolRaw, err := s.queryUnlocked(buildSQL(`
		SELECT tool, count() AS n
		FROM triage
		WHERE ts >= fromUnixTimestamp64Milli(`, cutoffMS, `, 'UTC')
		GROUP BY tool
		ORDER BY n DESC, tool ASC
	`), "JSONEachRow")
	if err != nil {
		s.mu.Unlock()
		return Summary{}, err
	}

	piiRaw, err := s.queryUnlocked(buildSQL(`
		SELECT sumMap(pii_counts) AS totals
		FROM triage
		WHERE ts >= fromUnixTimestamp64Milli(`, cutoffMS, `, 'UTC')
	`), "JSONEachRow")
	s.mu.Unlock()
	if err != nil {
		return Summary{}, err
	}

	chain, err := s.VerifyChain()
	if err != nil {
		return Summary{}, err
	}

	sum := Summary{
		ByTool:    []ToolCount{},
		PIITotals: map[string]uint64{},
		Chain:     chain,
	}

	if rows, derr := decodeJSONLines[map[string]any](kpiRaw); derr == nil && len(rows) > 0 {
		sum.Incidents = toInt(rows[0]["total"])
		sum.AutoHandled = toInt(rows[0]["auto_handled"])
		sum.AskedHuman = toInt(rows[0]["asked_human"])
		sum.Escalated = toInt(rows[0]["escalated"])
	}
	if rows, derr := decodeJSONLines[map[string]any](toolRaw); derr == nil {
		for _, r := range rows {
			tool, _ := r["tool"].(string)
			sum.ByTool = append(sum.ByTool, ToolCount{Tool: tool, Count: toInt(r["n"])})
		}
	}
	if rows, derr := decodeJSONLines[struct {
		Totals map[string]any `json:"totals"`
	}](piiRaw); derr == nil && len(rows) > 0 {
		for k, v := range rows[0].Totals {
			sum.PIITotals[k] = uint64(toInt(v))
		}
	}
	return sum, nil
}

// WriteCSVFile writes ExportCSV output cleanly to outPath.
func (s *Store) WriteCSVFile(since time.Duration, outPath string) (int, error) {
	data, err := s.ExportCSV(since)
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return 0, err
	}
	if err := os.WriteFile(outPath, data, 0o600); err != nil {
		return 0, err
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) <= 1 {
		return 0, nil
	}
	return len(lines) - 1, nil
}

func decodeJSONLines[T any](raw string) ([]T, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []T{}, nil
	}
	lines := strings.Split(trimmed, "\n")
	out := make([]T, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var item T
		if err := json.Unmarshal([]byte(line), &item); err != nil {
			return nil, fmt.Errorf("decode ClickHouse JSON row: %w", err)
		}
		out = append(out, item)
	}
	return out, nil
}

func toInt(v any) int {
	switch tv := v.(type) {
	case float64:
		return int(tv)
	case int:
		return tv
	case int64:
		return int(tv)
	case string:
		n, _ := strconv.Atoi(tv)
		return n
	default:
		return 0
	}
}
