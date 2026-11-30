package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"
)

// BountySnapshot is metadata obtained from a provider. ScopeCode marks a
// temporarily incomplete scope so it does not replace the last complete one.
type BountySnapshot struct {
	Program   BountyProgram
	Scopes    []BountyScope
	ScopeCode string
}

type BountySyncIssue struct {
	ExternalID string
	State      string
	Code       string
}

type BountyBatch struct {
	Programs   []BountySnapshot
	Issues     []BountySyncIssue
	Complete   bool // the complete list, including programs excluded from import, was read
	Connection BountyConnection
}

type BountySyncSummary struct {
	Provider    string `json:"provider"`
	State       string `json:"state"`
	Code        string `json:"code"`
	Message     string `json:"message"`
	Added       int    `json:"added"`
	Changed     int    `json:"changed"`
	Unchanged   int    `json:"unchanged"`
	Unavailable int    `json:"unavailable"`
	Errors      int    `json:"errors"`
}

// BeginBountySync allocates a revision before network I/O. Only the newest
// sync for a credential can apply its snapshot, even across server instances.
func (d *DB) BeginBountySync(ctx context.Context, provider string) (BountyProvider, error) {
	return scanBountyProvider(d.QueryRowContext(ctx, `UPDATE bounty_providers SET revision=revision+1
		WHERE provider=$1 RETURNING `+bountyProviderCols+`,token_secret`, provider), true)
}

func (d *DB) ApplyBountyBatch(ctx context.Context, config BountyProvider, batch BountyBatch) (BountySyncSummary, error) {
	summary := BountySyncSummary{Provider: config.Provider, State: batch.Connection.State,
		Code: batch.Connection.Code, Message: batch.Connection.Message}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return summary, err
	}
	defer tx.Rollback()

	var revision int64
	var createdAt time.Time
	err = tx.QueryRowContext(ctx, `SELECT revision,created_at FROM bounty_providers WHERE provider=$1 FOR UPDATE`, config.Provider).
		Scan(&revision, &createdAt)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (revision != config.Revision || !createdAt.Equal(config.CreatedAt))) {
		return summary, ErrBountyProviderChanged
	}
	if err != nil {
		return summary, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE bounty_providers SET connection_state=$2,error_code=$3,error_message=$4,last_verified_at=now()
		WHERE provider=$1`, config.Provider, summary.State, summary.Code, summary.Message); err != nil {
		return summary, err
	}
	if !batch.Complete && summary.State != "connected" {
		result, err := tx.ExecContext(ctx, `UPDATE bounty_programs SET sync_status='error',sync_error=$2 WHERE provider=$1`,
			config.Provider, summary.Code)
		if err != nil {
			return summary, err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return summary, err
		}
		summary.Errors = int(count)
		return summary, tx.Commit()
	}

	seen := make(map[string]bool, len(batch.Programs)+len(batch.Issues))
	for _, snapshot := range batch.Programs {
		if seen[snapshot.Program.ExternalID] {
			continue
		}
		seen[snapshot.Program.ExternalID] = true
		outcome, err := upsertBountySnapshot(ctx, tx, config.Provider, snapshot)
		if err != nil {
			return summary, err
		}
		switch outcome {
		case "added":
			summary.Added++
		case "changed":
			summary.Changed++
		default:
			summary.Unchanged++
		}
		if snapshot.ScopeCode != "" {
			summary.Errors++
		}
	}
	for _, issue := range batch.Issues {
		if seen[issue.ExternalID] {
			continue
		}
		seen[issue.ExternalID] = true
		count, err := markBountyIssue(ctx, tx, config.Provider, issue)
		if err != nil {
			return summary, err
		}
		if issue.State == "unavailable" {
			summary.Unavailable += count
		} else if issue.Code != "bounty_unknown" || count > 0 {
			summary.Errors++
		}
	}
	if batch.Complete {
		missing, err := markMissingBountyPrograms(ctx, tx, config.Provider, seen)
		if err != nil {
			return summary, err
		}
		summary.Unavailable += missing
	}
	return summary, tx.Commit()
}

func markBountyIssue(ctx context.Context, tx *sql.Tx, provider string, issue BountySyncIssue) (int, error) {
	result, err := tx.ExecContext(ctx, `UPDATE bounty_programs SET sync_status=$3,sync_error=$4
		WHERE provider=$1 AND external_id=$2`, provider, issue.ExternalID, issue.State, issue.Code)
	if err != nil {
		return 0, err
	}
	count, err := result.RowsAffected()
	return int(count), err
}

func markMissingBountyPrograms(ctx context.Context, tx *sql.Tx, provider string, seen map[string]bool) (int, error) {
	rows, err := tx.QueryContext(ctx, `SELECT external_id FROM bounty_programs WHERE provider=$1`, provider)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	missing := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return 0, err
		}
		if !seen[id] {
			missing = append(missing, id)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(missing) == 0 {
		return 0, nil
	}
	_, err = tx.ExecContext(ctx, `UPDATE bounty_programs SET sync_status='unavailable',sync_error='program_unavailable'
		WHERE provider=$1 AND external_id=ANY($2::text[])`, provider, missing)
	return len(missing), err
}

func validBountyValue(value string, values ...string) string {
	if slices.Contains(values, value) {
		return value
	}
	return BountyUnknown
}

func normalizeBountyProgram(p BountyProgram) BountyProgram {
	p.ExternalID = strings.TrimSpace(p.ExternalID)
	p.Name = strings.TrimSpace(p.Name)
	p.Status = validBountyValue(p.Status, "draft", "launching", "launch_paused", "active", "paused", "finalizing", "ended", "canceling", "canceled")
	p.SubmissionStatus = validBountyValue(p.SubmissionStatus, "not_open", "accepting", "paused", "closed")
	p.Visibility = validBountyValue(p.Visibility, "public", "registered", "private")
	p.Participation = validBountyValue(p.Participation, "open", "application", "invitation")
	p.Kind = validBountyValue(p.Kind, "bounty", "vdp", "other")
	p.PayoutCurrency = strings.ToUpper(strings.TrimSpace(p.PayoutCurrency))
	for _, amount := range []**float64{&p.PayoutMin, &p.PayoutMax} {
		if value := *amount; value != nil && (*value < 0 || math.IsNaN(*value) || math.IsInf(*value, 0)) {
			*amount = nil
		}
	}
	return p
}

type bountyScopeKey struct{ assetType, item string }

func scopeBountyKey(s BountyScope) bountyScopeKey {
	return bountyScopeKey{s.AssetType, s.Item}
}

func scopeBountyValue(s BountyScope) BountyScope {
	return BountyScope{Item: s.Item, AssetType: s.AssetType, Stance: s.Stance, SubmissionEligible: s.SubmissionEligible,
		BountyEligible: s.BountyEligible, Note: s.Note}
}

func normalizeBountyScopes(scopes []BountyScope) []BountyScope {
	type entry struct {
		scope BountyScope
		notes map[string]bool
	}
	items := make(map[bountyScopeKey]entry, len(scopes))
	for _, input := range scopes {
		scope := scopeBountyValue(input)
		scope.Item = strings.TrimSpace(scope.Item)
		if scope.Item == "" {
			continue
		}
		scope.AssetType = strings.TrimSpace(scope.AssetType)
		if scope.AssetType == "" {
			scope.AssetType = BountyUnknown
		}
		scope.Stance = validBountyValue(scope.Stance, "in", "out")
		key := scopeBountyKey(scope)
		current, ok := items[key]
		if !ok {
			current = entry{scope: scope, notes: map[string]bool{}}
		} else {
			if current.scope.Stance != scope.Stance {
				current.scope.Stance = BountyUnknown
			}
			if !reflect.DeepEqual(current.scope.SubmissionEligible, scope.SubmissionEligible) {
				current.scope.SubmissionEligible = nil
			}
			if !reflect.DeepEqual(current.scope.BountyEligible, scope.BountyEligible) {
				current.scope.BountyEligible = nil
			}
		}
		if scope.Note != "" {
			current.notes[scope.Note] = true
		}
		items[key] = current
	}
	normalized := make([]BountyScope, 0, len(items))
	for _, item := range items {
		notes := make([]string, 0, len(item.notes))
		for note := range item.notes {
			notes = append(notes, note)
		}
		sort.Strings(notes)
		item.scope.Note = strings.Join(notes, "\n\n")
		normalized = append(normalized, item.scope)
	}
	sort.Slice(normalized, func(i, j int) bool {
		if normalized[i].AssetType != normalized[j].AssetType {
			return normalized[i].AssetType < normalized[j].AssetType
		}
		return normalized[i].Item < normalized[j].Item
	})
	return normalized
}

// bountySnapshotFields excludes timestamps and sync metadata.
func bountySnapshotFields(p BountyProgram) []any {
	return []any{p.Name, p.URL, p.Status, p.SubmissionStatus, p.Visibility, p.Participation, p.Kind,
		p.PayoutCurrency, p.PayoutMin, p.PayoutMax, p.SourceStatus, p.PolicyText}
}

func bountyContentHash(p BountyProgram, scopes []BountyScope) (string, error) {
	raw, err := json.Marshal(struct {
		Fields []any
		Scopes []BountyScope
	}{bountySnapshotFields(p), scopes})
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:]), nil
}

func upsertBountySnapshot(ctx context.Context, tx *sql.Tx, provider string, snapshot BountySnapshot) (string, error) {
	next := normalizeBountyProgram(snapshot.Program)
	if next.ExternalID == "" || next.Name == "" {
		return "", errors.New("empty bounty program identity")
	}
	old, err := scanBountyProgram(tx.QueryRowContext(ctx, `SELECT `+bountyProgramCols+` FROM bounty_programs p
		WHERE p.provider=$1 AND p.external_id=$2 FOR UPDATE`, provider, next.ExternalID), false)
	initial := errors.Is(err, sql.ErrNoRows)
	if err != nil && !initial {
		return "", err
	}
	before, after := []BountyScope{}, normalizeBountyScopes(snapshot.Scopes)
	if !initial {
		stored, err := bountyScopes(ctx, tx, old.ID)
		if err != nil {
			return "", err
		}
		before = normalizeBountyScopes(stored)
	}
	next.SyncStatus = "synced"
	if snapshot.ScopeCode != "" {
		after = before
		if next.PolicyText == "" && !initial {
			next.PolicyText = old.PolicyText
		}
		next.SyncStatus, next.SyncError = "error", snapshot.ScopeCode
	}
	next.ContentHash, err = bountyContentHash(next, after)
	if err != nil {
		return "", err
	}
	scopesChanged := !reflect.DeepEqual(before, after)
	outcome := "unchanged"
	next.Version = old.Version
	if initial {
		next.Version, outcome = 1, "added"
	} else if scopesChanged || (next.ContentHash != old.ContentHash &&
		!reflect.DeepEqual(bountySnapshotFields(old), bountySnapshotFields(next))) {
		// Compare stored fields when an older release used a different hash format.
		next.Version++
		outcome = "changed"
	}

	err = tx.QueryRowContext(ctx, `INSERT INTO bounty_programs
		(provider,external_id,name,url,status,submission_status,visibility,participation,kind,payout_currency,payout_min,payout_max,
		 source_status,policy_text,version,content_hash,sync_status,sync_error,platform_updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
		ON CONFLICT (provider,external_id) DO UPDATE SET name=EXCLUDED.name,url=EXCLUDED.url,status=EXCLUDED.status,
		  submission_status=EXCLUDED.submission_status,visibility=EXCLUDED.visibility,participation=EXCLUDED.participation,kind=EXCLUDED.kind,
		  payout_currency=EXCLUDED.payout_currency,payout_min=EXCLUDED.payout_min,payout_max=EXCLUDED.payout_max,source_status=EXCLUDED.source_status,
		  policy_text=EXCLUDED.policy_text,version=EXCLUDED.version,content_hash=EXCLUDED.content_hash,sync_status=EXCLUDED.sync_status,
		  sync_error=EXCLUDED.sync_error,last_synced_at=CASE WHEN EXCLUDED.sync_status='synced' THEN now() ELSE bounty_programs.last_synced_at END,
		  platform_updated_at=EXCLUDED.platform_updated_at RETURNING id`,
		provider, next.ExternalID, next.Name, next.URL, next.Status, next.SubmissionStatus, next.Visibility, next.Participation,
		next.Kind, next.PayoutCurrency, next.PayoutMin, next.PayoutMax, next.SourceStatus, next.PolicyText,
		next.Version, next.ContentHash, next.SyncStatus, next.SyncError, next.PlatformUpdatedAt).Scan(&next.ID)
	if err != nil {
		return "", err
	}
	if scopesChanged {
		if err := replaceBountyScopes(ctx, tx, next.ID, before, after); err != nil {
			return "", err
		}
	}
	return outcome, nil
}

func replaceBountyScopes(ctx context.Context, tx *sql.Tx, id int64, before, after []BountyScope) error {
	previous := make(map[bountyScopeKey]BountyScope, len(before))
	for _, scope := range before {
		previous[scopeBountyKey(scope)] = scope
	}
	for _, scope := range after {
		key := scopeBountyKey(scope)
		old, found := previous[key]
		delete(previous, key)
		if found && reflect.DeepEqual(old, scope) {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO bounty_scopes (program_id,item,asset_type,stance,submission_eligible,bounty_eligible,note)
			VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (program_id,asset_type,item) DO UPDATE SET stance=EXCLUDED.stance,
			submission_eligible=EXCLUDED.submission_eligible,bounty_eligible=EXCLUDED.bounty_eligible,note=EXCLUDED.note`,
			id, scope.Item, scope.AssetType, scope.Stance, scope.SubmissionEligible, scope.BountyEligible, scope.Note); err != nil {
			return err
		}
	}
	for _, scope := range previous {
		if _, err := tx.ExecContext(ctx, `DELETE FROM bounty_scopes WHERE program_id=$1 AND asset_type=$2 AND item=$3`,
			id, scope.AssetType, scope.Item); err != nil {
			return fmt.Errorf("remove stale bounty scope: %w", err)
		}
	}
	return nil
}
