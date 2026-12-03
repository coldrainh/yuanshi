package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	BountyUnknown       = "unknown"
	BountyProviderChaos = "chaos"
)

var (
	ErrBountyCredentialRequired = errors.New("a token is required")
	ErrBountyProviderChanged    = errors.New("platform credentials or sync changed")
)

func IsBountyProvider(provider string) bool {
	switch provider {
	case "intigriti", "hackerone", "bugcrowd", BountyProviderChaos:
		return true
	default:
		return false
	}
}

type BountyProvider struct {
	Provider        string     `json:"provider"`
	Configured      bool       `json:"configured"`
	TokenID         string     `json:"token_id"`
	TokenSecret     string     `json:"-"`
	TokenHint       string     `json:"token_hint"`
	Revision        int64      `json:"-"`
	ConnectionState string     `json:"connection_state"`
	ErrorCode       string     `json:"error_code"`
	ErrorMessage    string     `json:"error_message"`
	LastVerifiedAt  *time.Time `json:"last_verified_at"`
	CreatedAt       time.Time  `json:"created_at,omitzero"`
	UpdatedAt       time.Time  `json:"updated_at,omitzero"`
}

type BountyConnection struct {
	State   string
	Code    string
	Message string
}

const bountyProviderCols = `provider,token_id,token_hint,revision,connection_state,error_code,error_message,last_verified_at,created_at,updated_at`

type bountyScanner interface {
	Scan(...any) error
}

func scanBountyProvider(row bountyScanner, withSecret bool) (BountyProvider, error) {
	p := BountyProvider{Configured: true}
	dest := []any{&p.Provider, &p.TokenID, &p.TokenHint, &p.Revision, &p.ConnectionState,
		&p.ErrorCode, &p.ErrorMessage, &p.LastVerifiedAt, &p.CreatedAt, &p.UpdatedAt}
	if withSecret {
		dest = append(dest, &p.TokenSecret)
	}
	err := row.Scan(dest...)
	return p, err
}

func (d *DB) ListBountyProviders(ctx context.Context) ([]BountyProvider, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+bountyProviderCols+` FROM bounty_providers ORDER BY provider`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []BountyProvider{}
	for rows.Next() {
		item, err := scanBountyProvider(rows, false)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (d *DB) BountyCredentials(ctx context.Context, provider string) (BountyProvider, error) {
	return scanBountyProvider(d.QueryRowContext(ctx, `SELECT `+bountyProviderCols+`,token_secret FROM bounty_providers WHERE provider=$1`, provider), true)
}

func bountyTokenHint(secret string) string {
	digits := []rune(secret)
	if len(digits) <= 4 {
		return "••••"
	}
	return "•••• " + string(digits[len(digits)-4:])
}

// SaveBountyProvider keeps an existing secret when the replacement field is blank.
func (d *DB) SaveBountyProvider(ctx context.Context, provider, tokenID, secret string) (BountyProvider, error) {
	if secret == "" {
		p, err := scanBountyProvider(d.QueryRowContext(ctx, `UPDATE bounty_providers
			SET token_id=$2, revision=revision+1, connection_state='unchecked',
			    error_code='', error_message='', last_verified_at=NULL WHERE provider=$1
			RETURNING `+bountyProviderCols, provider, tokenID), false)
		if errors.Is(err, sql.ErrNoRows) {
			return p, ErrBountyCredentialRequired
		}
		return p, err
	}
	return scanBountyProvider(d.QueryRowContext(ctx, `INSERT INTO bounty_providers (provider,token_id,token_secret,token_hint)
		VALUES ($1,$2,$3,$4) ON CONFLICT (provider) DO UPDATE SET
		    token_id=EXCLUDED.token_id, token_secret=EXCLUDED.token_secret, token_hint=EXCLUDED.token_hint,
		    revision=bounty_providers.revision+1, connection_state='unchecked', error_code='', error_message='', last_verified_at=NULL
		RETURNING `+bountyProviderCols, provider, tokenID, secret, bountyTokenHint(secret)), false)
}

func (d *DB) DeleteBountyProvider(ctx context.Context, provider string) error {
	_, err := d.ExecContext(ctx, `DELETE FROM bounty_providers WHERE provider=$1`, provider)
	return err
}

func (d *DB) SetBountyConnection(ctx context.Context, config BountyProvider, result BountyConnection) (BountyProvider, error) {
	p, err := scanBountyProvider(d.QueryRowContext(ctx, `UPDATE bounty_providers
		SET connection_state=$4,error_code=$5,error_message=$6,last_verified_at=now()
		WHERE provider=$1 AND revision=$2 AND created_at=$3 RETURNING `+bountyProviderCols,
		config.Provider, config.Revision, config.CreatedAt, result.State, result.Code, result.Message), false)
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrBountyProviderChanged
	}
	return p, err
}

type BountyProgram struct {
	ID                int64      `json:"id"`
	Provider          string     `json:"provider"`
	ExternalID        string     `json:"external_id"`
	Name              string     `json:"name"`
	URL               string     `json:"url"`
	Status            string     `json:"status"`
	SubmissionStatus  string     `json:"submission_status"`
	Visibility        string     `json:"visibility"`
	Participation     string     `json:"participation"`
	Kind              string     `json:"kind"`
	PayoutCurrency    string     `json:"payout_currency"`
	PayoutMin         *float64   `json:"payout_min"`
	PayoutMax         *float64   `json:"payout_max"`
	SourceStatus      string     `json:"source_status"`
	PolicyText        string     `json:"policy_text,omitempty"`
	Version           int        `json:"-"`
	ContentHash       string     `json:"-"`
	SyncStatus        string     `json:"sync_status"`
	SyncError         string     `json:"sync_error"`
	LastSyncedAt      time.Time  `json:"last_synced_at"`
	PlatformUpdatedAt *time.Time `json:"platform_updated_at"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
	ScopeIn           int        `json:"scope_in"`
	ScopeOut          int        `json:"scope_out"`
	ScopeUnknown      int        `json:"scope_unknown"`
	ScopeNoBounty     int        `json:"scope_no_bounty"`
	TaskID            *int64     `json:"task_id"` // set when a task was already launched for this program
}

type BountyScope struct {
	ID                 int64     `json:"id,omitempty"`
	ProgramID          int64     `json:"program_id,omitempty"`
	Item               string    `json:"item"`
	AssetType          string    `json:"asset_type"`
	Stance             string    `json:"stance"`
	SubmissionEligible *bool     `json:"submission_eligible"`
	BountyEligible     *bool     `json:"bounty_eligible"`
	Note               string    `json:"note"`
	CreatedAt          time.Time `json:"created_at,omitzero"`
	UpdatedAt          time.Time `json:"updated_at,omitzero"`
}

type BountyProgramDetail struct {
	BountyProgram
	Scopes []BountyScope `json:"scopes"`
}

type BountyCatalogCounts struct {
	All       int `json:"all"`
	Accepting int `json:"accepting"`
	Issues    int `json:"issues"`
}

type BountyProgramFilter struct {
	Q, Provider, Status, SubmissionStatus, Visibility, Participation, Kind, Currency, SyncStatus, View, Sort string
}

const bountyProgramCols = `p.id,p.provider,p.external_id,p.name,p.url,p.status,p.submission_status,
	p.visibility,p.participation,p.kind,p.payout_currency,p.payout_min,p.payout_max,p.source_status,p.policy_text,
	p.version,p.content_hash,p.sync_status,p.sync_error,p.last_synced_at,p.platform_updated_at,p.created_at,p.updated_at`
const bountyCatalogFrom = ` FROM bounty_programs p`
const bountyScopeSummary = ` LEFT JOIN LATERAL (
	SELECT count(*) FILTER (WHERE stance='in') AS ins, count(*) FILTER (WHERE stance='out') AS outs,
	       count(*) FILTER (WHERE stance='unknown') AS unknowns,
	       count(*) FILTER (WHERE stance='in' AND bounty_eligible IS FALSE) AS unpaid
	FROM bounty_scopes WHERE program_id=p.id
) scopes ON true`
const bountyProgramSummaryCols = `,scopes.ins,scopes.outs,scopes.unknowns,scopes.unpaid`
const bountyTaskJoin = ` LEFT JOIN bounty_program_tasks bt ON bt.program_id=p.id`
const bountyProgramTaskCol = `,bt.task_id`

func scanBountyProgram(row bountyScanner, summary bool) (BountyProgram, error) {
	var p BountyProgram
	fields := []any{&p.ID, &p.Provider, &p.ExternalID, &p.Name, &p.URL, &p.Status, &p.SubmissionStatus,
		&p.Visibility, &p.Participation, &p.Kind, &p.PayoutCurrency, &p.PayoutMin, &p.PayoutMax, &p.SourceStatus,
		&p.PolicyText, &p.Version, &p.ContentHash, &p.SyncStatus, &p.SyncError, &p.LastSyncedAt,
		&p.PlatformUpdatedAt, &p.CreatedAt, &p.UpdatedAt}
	if summary {
		fields = append(fields, &p.ScopeIn, &p.ScopeOut, &p.ScopeUnknown, &p.ScopeNoBounty, &p.TaskID)
	}
	err := row.Scan(fields...)
	return p, err
}

func bountyProgramWhere(f BountyProgramFilter) (string, []any) {
	var args []any
	conditions := []string{"true"}
	for _, term := range []struct{ column, value string }{
		{"p.provider", f.Provider}, {"p.status", f.Status}, {"p.submission_status", f.SubmissionStatus},
		{"p.visibility", f.Visibility}, {"p.participation", f.Participation}, {"p.kind", f.Kind},
		{"p.payout_currency", f.Currency}, {"p.sync_status", f.SyncStatus},
	} {
		if term.value != "" {
			args = append(args, term.value)
			conditions = append(conditions, fmt.Sprintf("%s=$%d", term.column, len(args)))
		}
	}
	if q := strings.TrimSpace(f.Q); q != "" {
		args = append(args, q)
		conditions = append(conditions, fmt.Sprintf(`(strpos(lower(p.name),lower($%[1]d))>0 OR strpos(lower(p.external_id),lower($%[1]d))>0 OR
			EXISTS (SELECT 1 FROM bounty_scopes b WHERE b.program_id=p.id AND strpos(lower(b.item),lower($%[1]d))>0))`, len(args)))
	}
	switch f.View {
	case "accepting":
		conditions = append(conditions, "p.submission_status='accepting'")
	case "issues":
		conditions = append(conditions, "p.sync_status<>'synced'")
	}
	return " WHERE " + strings.Join(conditions, " AND "), args
}

func (d *DB) ListBountyPrograms(ctx context.Context, f BountyProgramFilter) ([]BountyProgram, BountyCatalogCounts, error) {
	var counts BountyCatalogCounts
	where, args := bountyProgramWhere(f)
	order := `CASE WHEN p.status='active' THEN 0 WHEN p.status IN ('ended','canceled') THEN 2 ELSE 1 END,p.last_synced_at DESC,p.id DESC`
	switch f.Sort {
	case "payout_desc":
		order = `NULLIF(p.payout_currency,'') ASC NULLS LAST,COALESCE(p.payout_max,p.payout_min) DESC NULLS LAST,p.id DESC`
	case "synced_desc":
		order = `p.last_synced_at DESC,p.id DESC`
	case "updated_desc":
		order = `p.platform_updated_at DESC NULLS LAST,p.id DESC`
	}
	err := d.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER (WHERE p.submission_status='accepting'),
		count(*) FILTER (WHERE p.sync_status<>'synced')`+bountyCatalogFrom).
		Scan(&counts.All, &counts.Accepting, &counts.Issues)
	if err != nil {
		return nil, counts, err
	}
	rows, err := d.QueryContext(ctx, `SELECT `+bountyProgramCols+bountyProgramSummaryCols+bountyProgramTaskCol+bountyCatalogFrom+bountyScopeSummary+bountyTaskJoin+where+" ORDER BY "+order, args...)
	if err != nil {
		return nil, counts, err
	}
	defer rows.Close()
	programs := []BountyProgram{}
	for rows.Next() {
		p, err := scanBountyProgram(rows, true)
		if err != nil {
			return nil, counts, err
		}
		p.PolicyText = ""
		programs = append(programs, p)
	}
	return programs, counts, rows.Err()
}

func bountyScopes(ctx context.Context, tx *sql.Tx, id int64) ([]BountyScope, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id,program_id,item,asset_type,stance,submission_eligible,bounty_eligible,note,created_at,updated_at
		FROM bounty_scopes WHERE program_id=$1 ORDER BY asset_type,item`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	scopes := []BountyScope{}
	for rows.Next() {
		var s BountyScope
		if err := rows.Scan(&s.ID, &s.ProgramID, &s.Item, &s.AssetType, &s.Stance,
			&s.SubmissionEligible, &s.BountyEligible, &s.Note, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return nil, err
		}
		scopes = append(scopes, s)
	}
	return scopes, rows.Err()
}

func (d *DB) BountyProgramDetail(ctx context.Context, id int64) (BountyProgramDetail, error) {
	var detail BountyProgramDetail
	tx, err := d.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return detail, err
	}
	defer tx.Rollback()
	detail.BountyProgram, err = scanBountyProgram(tx.QueryRowContext(ctx,
		`SELECT `+bountyProgramCols+bountyProgramSummaryCols+bountyProgramTaskCol+bountyCatalogFrom+bountyScopeSummary+bountyTaskJoin+` WHERE p.id=$1`, id), true)
	if err != nil {
		return detail, err
	}
	detail.Scopes, err = bountyScopes(ctx, tx, id)
	if err != nil {
		return detail, err
	}
	return detail, tx.Commit()
}
