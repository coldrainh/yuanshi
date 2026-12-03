package db

import (
	"context"
	"time"
)

// BountyExclusionPolicy is a copy of program-page prose for the catalog detail.
type BountyExclusionPolicy struct {
	Text      string     `json:"text"`
	Source    string     `json:"source"`
	SourceURL string     `json:"source_url"`
	UpdatedAt *time.Time `json:"updated_at"`
}

type BountyExclusionPolicyState struct {
	ProgramURL string
	Public     bool
	Policy     *BountyExclusionPolicy
	Revision   int64
}

func (d *DB) IntigritiExclusionPolicy(ctx context.Context, programID int64) (BountyExclusionPolicyState, error) {
	var state BountyExclusionPolicyState
	var policy BountyExclusionPolicy
	err := d.QueryRowContext(ctx, `
		SELECT p.url, p.visibility='public', COALESCE(e.body,''), COALESCE(e.source,''),
		       COALESCE(e.source_url,''), e.updated_at, COALESCE(e.revision,0)
		FROM bounty_programs p
		LEFT JOIN bounty_exclusion_policies e ON e.program_id=p.id
		WHERE p.id=$1 AND p.provider='intigriti'`, programID).Scan(
		&state.ProgramURL, &state.Public, &policy.Text, &policy.Source, &policy.SourceURL, &policy.UpdatedAt, &state.Revision)
	if err == nil && state.Revision > 0 {
		state.Policy = &policy
	}
	return state, err
}

// SaveIntigritiExclusionPolicy uses the read revision so a slow website read
// cannot replace a more recent copy saved while the request was in flight.
func (d *DB) SaveIntigritiExclusionPolicy(ctx context.Context, programID int64, before BountyExclusionPolicyState, policy BountyExclusionPolicy) (BountyExclusionPolicy, error) {
	err := d.QueryRowContext(ctx, `
		INSERT INTO bounty_exclusion_policies (program_id, body, source, source_url)
		SELECT p.id,$2,$3,$4 FROM bounty_programs p
		WHERE p.id=$1 AND p.provider='intigriti'
		  AND ($3='manual' OR (p.visibility='public' AND p.url=$5))
		ON CONFLICT (program_id) DO UPDATE
		SET body=EXCLUDED.body, source=EXCLUDED.source, source_url=EXCLUDED.source_url,
		    revision=bounty_exclusion_policies.revision+1, updated_at=now()
		WHERE bounty_exclusion_policies.revision=$6
		RETURNING updated_at`, programID, policy.Text, policy.Source, policy.SourceURL, before.ProgramURL, before.Revision).Scan(&policy.UpdatedAt)
	return policy, err
}
