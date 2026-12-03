package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func openBountyTestDB(t *testing.T) *DB {
	t.Helper()
	config, err := pgx.ParseConfig(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	admin := stdlib.OpenDB(*config)
	t.Cleanup(func() { admin.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := admin.PingContext(ctx); err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	name := "bounty_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	identifier := pgx.Identifier{name}.Sanitize()
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+identifier); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP SCHEMA " + identifier + " CASCADE"); err != nil {
			t.Error(err)
		}
	})
	config.RuntimeParams["search_path"] = name
	d := &DB{stdlib.OpenDB(*config)}
	t.Cleanup(func() { d.Close() })
	for range 2 {
		if _, err := d.ExecContext(t.Context(), schemaSQL); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func applyBountyTestBatch(t *testing.T, d *DB, provider string, batch BountyBatch) BountySyncSummary {
	t.Helper()
	config, err := d.BeginBountySync(t.Context(), provider)
	if err != nil {
		t.Fatal(err)
	}
	summary, err := d.ApplyBountyBatch(t.Context(), config, batch)
	if err != nil {
		t.Fatal(err)
	}
	return summary
}

func TestChaosCatalogPersistsWithoutCredentialsOrTaskEligibility(t *testing.T) {
	d, ctx := openBountyTestDB(t), t.Context()
	const source = BountyProviderChaos
	provider, err := d.BountyCredentials(ctx, source)
	if err != nil || !provider.Configured || provider.TokenID != "" || provider.TokenSecret != "" || provider.TokenHint != "" {
		t.Fatalf("public source configuration: configured=%t err=%v", provider.Configured, err)
	}

	const link = "https://sample.example/policy"
	batch := BountyBatch{Complete: true, Connection: BountyConnection{State: "connected"}, Programs: []BountySnapshot{{
		Program: BountyProgram{ExternalID: link, Name: "Paid fixture", URL: link, Visibility: "public", Kind: "bounty"},
	}}}
	if summary := applyBountyTestBatch(t, d, source, batch); summary.Added != 1 || summary.Errors != 0 {
		t.Fatalf("first import: %+v", summary)
	}
	if summary := applyBountyTestBatch(t, d, source, batch); summary.Unchanged != 1 || summary.Errors != 0 {
		t.Fatalf("repeated import: %+v", summary)
	}
	rows, _, err := d.ListBountyPrograms(ctx, BountyProgramFilter{Provider: source, Q: "sample.example"})
	if err != nil || len(rows) != 1 || rows[0].URL != link || rows[0].Status != BountyUnknown || rows[0].ScopeIn != 0 {
		t.Fatalf("public catalog filter: rows=%+v err=%v", rows, err)
	}

	// Even a stored entry with values that normally qualify stays out of the task queue.
	batch.Programs[0].Program.Status = "active"
	batch.Programs[0].Program.Participation = "open"
	batch.Programs[0].Scopes = []BountyScope{{Item: "fixture.example", Stance: "in"}}
	applyBountyTestBatch(t, d, source, batch)
	if count, err := d.CountBountyAutoTaskCandidates(ctx); err != nil || count != 0 {
		t.Fatalf("catalog-only entries in task queue: count=%d err=%v", count, err)
	}
}

func TestBountySnapshotSyncLifecycle(t *testing.T) {
	d, ctx := openBountyTestDB(t), t.Context()
	if _, err := d.SaveBountyProvider(ctx, "hackerone", "fixture", "test-secret-8fa1"); err != nil {
		t.Fatal(err)
	}
	no := false
	snapshot := BountySnapshot{Program: BountyProgram{ExternalID: "123", Name: "Catalog fixture", SourceStatus: "public_mode",
		Kind: "bounty", SubmissionStatus: "accepting", PayoutCurrency: "usd"}, Scopes: []BountyScope{
		{Item: "catalog.example", AssetType: "URL", Stance: "in", BountyEligible: &no},
		{Item: "Legacy Mobile App", AssetType: "iOS", Stance: "out"},
	}}
	batch := BountyBatch{Complete: true, Connection: BountyConnection{State: "connected"}, Programs: []BountySnapshot{snapshot}}
	if summary := applyBountyTestBatch(t, d, "hackerone", batch); summary.Added != 1 || summary.Errors != 0 {
		t.Fatalf("first import: %+v", summary)
	}
	rows, counts, err := d.ListBountyPrograms(ctx, BountyProgramFilter{Q: "CATALOG.EXAMPLE", View: "accepting", Currency: "USD"})
	if err != nil || len(rows) != 1 || counts != (BountyCatalogCounts{All: 1, Accepting: 1}) {
		t.Fatalf("catalog search: rows=%+v counts=%+v err=%v", rows, counts, err)
	}
	id := rows[0].ID
	getDetail := func() BountyProgramDetail {
		t.Helper()
		detail, err := d.BountyProgramDetail(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return detail
	}
	detail := getDetail()
	if detail.Version != 1 || detail.Status != "unknown" || detail.PayoutMin != nil || detail.PayoutMax != nil ||
		detail.SourceStatus != "public_mode" || detail.ScopeNoBounty != 1 {
		t.Fatalf("first snapshot: %+v", detail)
	}
	if len(detail.Scopes) != 2 || detail.Scopes[0].SubmissionEligible != nil {
		t.Fatalf("first scopes: %+v", detail)
	}
	var historyEntries int
	if err := d.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM bounty_reviews) + (SELECT count(*) FROM bounty_program_changes)`).
		Scan(&historyEntries); err != nil || historyEntries != 0 {
		t.Fatalf("sync created review history: count=%d err=%v", historyEntries, err)
	}
	if _, err := d.ExecContext(ctx, `INSERT INTO bounty_reviews (program_id,title,reason,program_version) VALUES ($1, 'Fixture', 'imported', 1)`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `INSERT INTO bounty_program_changes (program_id,version,title) VALUES ($1, 1, 'imported')`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE bounty_programs SET content_hash='legacy-format' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}

	updatedAt := time.Now().UTC()
	batch.Programs[0].Program.PlatformUpdatedAt = &updatedAt
	slices.Reverse(batch.Programs[0].Scopes)
	if summary := applyBountyTestBatch(t, d, "hackerone", batch); summary.Unchanged != 1 || getDetail().Version != 1 {
		t.Fatalf("order and platform timestamp changed the version: %+v", summary)
	}
	batch.Programs[0].Scopes = append(batch.Programs[0].Scopes, BountyScope{Item: "second.catalog.example", Stance: "in"})
	batch.Programs[0].Program.Status, batch.Programs[0].Program.PolicyText = "paused", "Updated rule"
	if summary := applyBountyTestBatch(t, d, "hackerone", batch); summary.Changed != 1 {
		t.Fatalf("scope and status change: %+v", summary)
	}
	detail = getDetail()
	if detail.Version != 2 || detail.Status != "paused" || detail.PolicyText != "Updated rule" || detail.ScopeIn != 2 {
		t.Fatalf("updated catalog snapshot: %+v", detail)
	}
	var reviewVersion, oldChangeCount int
	if err := d.QueryRowContext(ctx, `SELECT program_version FROM bounty_reviews WHERE program_id=$1`, id).Scan(&reviewVersion); err != nil || reviewVersion != 1 {
		t.Fatalf("legacy review changed: version=%d err=%v", reviewVersion, err)
	}
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM bounty_program_changes WHERE program_id=$1`, id).Scan(&oldChangeCount); err != nil || oldChangeCount != 1 {
		t.Fatalf("legacy changes changed: count=%d err=%v", oldChangeCount, err)
	}
	partial := batch.Programs[0]
	partial.ScopeCode, partial.Program.PolicyText, partial.Scopes = "scope_unavailable", "", nil
	partialBatch := BountyBatch{Complete: true, Connection: BountyConnection{State: "connected"}, Programs: []BountySnapshot{partial}}
	if summary := applyBountyTestBatch(t, d, "hackerone", partialBatch); summary.Errors != 1 || summary.Unchanged != 1 {
		t.Fatalf("withheld scope: %+v", summary)
	}
	withheld := getDetail()
	if withheld.SyncStatus != "error" || withheld.SyncError != "scope_unavailable" || withheld.PolicyText != detail.PolicyText ||
		withheld.Version != detail.Version || len(withheld.Scopes) != len(detail.Scopes) || !withheld.LastSyncedAt.Equal(detail.LastSyncedAt) {
		t.Fatalf("incomplete scope overwrote existing snapshot: %+v", withheld)
	}
	if summary := applyBountyTestBatch(t, d, "hackerone", BountyBatch{Connection: BountyConnection{State: "error", Code: "network"}}); summary.Errors != 1 {
		t.Fatalf("failed provider: %+v", summary)
	}
	failed := getDetail()
	if failed.SyncStatus != "error" || failed.SyncError != "network" || failed.Version != detail.Version || len(failed.Scopes) != len(detail.Scopes) || !failed.LastSyncedAt.Equal(detail.LastSyncedAt) {
		t.Fatalf("error overwrote existing snapshot: %+v", failed)
	}
	if summary := applyBountyTestBatch(t, d, "hackerone", BountyBatch{Complete: true, Connection: BountyConnection{State: "connected"}}); summary.Unavailable != 1 {
		t.Fatalf("source went missing: %+v", summary)
	}
	missing := getDetail()
	if missing.SyncStatus != "unavailable" || missing.SyncError != "program_unavailable" || missing.PolicyText != "Updated rule" {
		t.Fatalf("missing source snapshot: %+v", missing)
	}
	if summary := applyBountyTestBatch(t, d, "hackerone", batch); summary.Unchanged != 1 || getDetail().SyncStatus != "synced" {
		t.Fatalf("same program visible again: %+v", summary)
	}
}

func TestBountyProviderRedactionAndRevision(t *testing.T) {
	d, ctx := openBountyTestDB(t), t.Context()
	if _, err := d.SaveBountyProvider(ctx, "bugcrowd", "token-id", ""); !errors.Is(err, ErrBountyCredentialRequired) {
		t.Fatalf("blank secret: %v", err)
	}
	const secret = "local-token-6d40"
	saved, err := d.SaveBountyProvider(ctx, "bugcrowd", "token-id", secret)
	if err != nil || saved.TokenSecret != "" || saved.TokenHint != "•••• 6d40" || saved.ConnectionState != "unchecked" {
		t.Fatalf("bad credential summary: provider=%s configured=%t hint=%q err=%v", saved.Provider, saved.Configured, saved.TokenHint, err)
	}
	current, err := d.BeginBountySync(ctx, "bugcrowd")
	if err != nil || current.TokenSecret != secret {
		t.Fatal("sync could not read the original token")
	}
	raw, err := json.Marshal(current)
	if err != nil || strings.Contains(string(raw), secret) || strings.Contains(string(raw), "token_secret") {
		t.Fatal("redacted provider JSON exposed the secret")
	}
	if _, err := d.SaveBountyProvider(ctx, "bugcrowd", "updated-id", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ApplyBountyBatch(ctx, current, BountyBatch{Connection: BountyConnection{State: "connected"}}); !errors.Is(err, ErrBountyProviderChanged) {
		t.Fatalf("out-of-date sync applied: %v", err)
	}
	credentials, err := d.BountyCredentials(ctx, "bugcrowd")
	if err != nil || credentials.TokenSecret != secret || credentials.TokenID != "updated-id" {
		t.Fatal("editing only the identifier should preserve the token")
	}
	verified, err := d.SetBountyConnection(ctx, credentials, BountyConnection{State: "permission", Code: "insufficient_scope", Message: "Missing scope"})
	if err != nil || verified.LastVerifiedAt == nil || verified.ConnectionState != "permission" || verified.TokenSecret != "" {
		t.Fatalf("verification did not retain sanitized state: %v", err)
	}
	if err := d.DeleteBountyProvider(ctx, "bugcrowd"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.BountyCredentials(ctx, "bugcrowd"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("credential should be cleared: %v", err)
	}
}

func TestBountyScopeNormalizationRetainsUnknown(t *testing.T) {
	allowed, disallowed := true, false
	input := []BountyScope{
		{Item: "sample.example", AssetType: "URL", Stance: "out", SubmissionEligible: &disallowed, Note: "A"},
		{Item: " sample.example ", AssetType: "URL", Stance: "in", SubmissionEligible: &allowed, Note: "B"},
		{Item: "example.test", Stance: "invalid", BountyEligible: &disallowed},
	}
	before := normalizeBountyScopes(input)
	slices.Reverse(input)
	after := normalizeBountyScopes(input)
	prev, err := bountyContentHash(BountyProgram{}, before)
	if err != nil {
		t.Fatal(err)
	}
	next, err := bountyContentHash(BountyProgram{}, after)
	if err != nil || prev != next || len(after) != 2 || after[0].Stance != BountyUnknown || after[0].SubmissionEligible != nil || after[0].Note != "A\n\nB" {
		t.Fatalf("inconsistent scope input: %+v (%v)", after, err)
	}
}

func TestBountyAutoTaskCandidatesAndTaskLinks(t *testing.T) {
	d, ctx := openBountyTestDB(t), t.Context()
	if _, err := d.SaveBountyProvider(ctx, "hackerone", "fixture", "test-secret-3c17"); err != nil {
		t.Fatal(err)
	}
	program := func(external, status, submission, kind string, scopes ...BountyScope) BountySnapshot {
		return BountySnapshot{Program: BountyProgram{ExternalID: external, Name: "Program " + external, Status: status,
			SubmissionStatus: submission, Participation: "open", Kind: kind, SourceStatus: "public_mode"}, Scopes: scopes}
	}
	batch := BountyBatch{Complete: true, Connection: BountyConnection{State: "connected"}, Programs: []BountySnapshot{
		program("eligible", "active", "accepting", "bounty", BountyScope{Item: "app.eligible.example", Stance: "in"}),
		program("unknown-submission", "active", "", "bounty", BountyScope{Item: "app.unknown.example", Stance: "in"}),
		program("no-scope", "active", "accepting", "bounty", BountyScope{Item: "legacy.example", Stance: "out"}),
		program("ended", "ended", "accepting", "bounty", BountyScope{Item: "app.ended.example", Stance: "in"}),
		program("vdp", "active", "accepting", "vdp", BountyScope{Item: "app.vdp.example", Stance: "in"}),
	}}
	applyBountyTestBatch(t, d, "hackerone", batch)

	if count, err := d.CountBountyAutoTaskCandidates(ctx); err != nil || count != 2 {
		t.Fatalf("candidate count: count=%d err=%v", count, err)
	}
	candidates, err := d.ListBountyAutoTaskCandidates(ctx, 10)
	if err != nil || len(candidates) != 2 {
		t.Fatalf("candidates: %+v err=%v", candidates, err)
	}
	var eligible BountyAutoTaskCandidate
	for _, candidate := range candidates {
		if candidate.ExternalID == "eligible" {
			eligible = candidate
		}
	}
	if eligible.ProgramID == 0 || eligible.ScopeIn != 1 || eligible.Version != 1 {
		t.Fatalf("eligible candidate: %+v", eligible)
	}
	programID := eligible.ProgramID

	rows, _, err := d.ListBountyPrograms(ctx, BountyProgramFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.ID == programID && row.TaskID != nil {
			t.Fatalf("unlaunched program reported task %v", *row.TaskID)
		}
	}

	task, err := d.CreateTaskWithOptions("auto task fixture", "fixture goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	recorded, err := d.RecordBountyProgramTask(ctx, programID, task.ID, eligible.Version, "auto")
	if err != nil || !recorded {
		t.Fatalf("record link: recorded=%t err=%v", recorded, err)
	}
	if again, err := d.RecordBountyProgramTask(ctx, programID, task.ID, 1, "manual"); err != nil || again {
		t.Fatalf("duplicate link: recorded=%t err=%v", again, err)
	}
	if linked, err := d.BountyProgramTask(ctx, programID); err != nil || linked != task.ID {
		t.Fatalf("linked task: task=%d err=%v", linked, err)
	}
	if count, err := d.CountBountyAutoTaskCandidates(ctx); err != nil || count != 1 {
		t.Fatalf("linked program left candidates: count=%d err=%v", count, err)
	}
	if count, err := d.CountBountyProgramTasks(ctx); err != nil || count != 1 {
		t.Fatalf("linked task count: count=%d err=%v", count, err)
	}
	detail, err := d.BountyProgramDetail(ctx, programID)
	if err != nil || detail.TaskID == nil || *detail.TaskID != task.ID {
		t.Fatalf("detail task link: %+v err=%v", detail.TaskID, err)
	}

	cfg, err := d.BountyAutoTaskConfig(ctx)
	if err != nil || cfg.Enabled || cfg.MaxPerRun != DefaultBountyAutoTaskMaxPerRun || cfg.WorkerCount != 0 || cfg.LLMProfileID != nil {
		t.Fatalf("default config: %+v err=%v", cfg, err)
	}
	zero := int64(0)
	saved, err := d.SaveBountyAutoTaskConfig(ctx, BountyAutoTaskConfig{Enabled: true, WorkerCount: -2, LLMProfileID: &zero, MaxPerRun: 999})
	if err != nil || !saved.Enabled || saved.WorkerCount != 0 || saved.LLMProfileID != nil || saved.MaxPerRun != MaxBountyAutoTaskMaxPerRun {
		t.Fatalf("normalized config: %+v err=%v", saved, err)
	}
	reread, err := d.BountyAutoTaskConfig(ctx)
	if err != nil || reread != saved {
		t.Fatalf("config roundtrip: %+v err=%v", reread, err)
	}
}
