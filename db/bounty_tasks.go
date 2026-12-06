package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// BountyAutoTaskConfig controls the automatic creation of pentest tasks for
// eligible bounty programs after a catalog sync. It is stored as JSON in the
// shared settings key-value table so no migration is needed for new options.
const bountyAutoTaskSetting = "bounty.auto_task"

const (
	DefaultBountyAutoTaskMaxPerRun = 3
	MaxBountyAutoTaskMaxPerRun     = 20
)

type BountyAutoTaskConfig struct {
	Enabled      bool   `json:"enabled"`
	WorkerCount  int    `json:"worker_count"`
	LLMProfileID *int64 `json:"llm_profile_id"`
	MaxPerRun    int    `json:"max_per_run"`
}

func DefaultBountyAutoTaskConfig() BountyAutoTaskConfig {
	return BountyAutoTaskConfig{MaxPerRun: DefaultBountyAutoTaskMaxPerRun}
}

func normalizeBountyAutoTaskConfig(cfg BountyAutoTaskConfig) BountyAutoTaskConfig {
	if cfg.MaxPerRun <= 0 {
		cfg.MaxPerRun = DefaultBountyAutoTaskMaxPerRun
	}
	if cfg.MaxPerRun > MaxBountyAutoTaskMaxPerRun {
		cfg.MaxPerRun = MaxBountyAutoTaskMaxPerRun
	}
	if cfg.WorkerCount < 0 {
		cfg.WorkerCount = 0
	}
	if cfg.LLMProfileID != nil && *cfg.LLMProfileID <= 0 {
		cfg.LLMProfileID = nil
	}
	return cfg
}

// BountyAutoTaskConfig reads the saved configuration. A missing or malformed
// value falls back to the safe default (disabled).
func (d *DB) BountyAutoTaskConfig(ctx context.Context) (BountyAutoTaskConfig, error) {
	cfg := DefaultBountyAutoTaskConfig()
	var raw string
	err := d.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=$1`, bountyAutoTaskSetting).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return DefaultBountyAutoTaskConfig(), nil
	}
	return normalizeBountyAutoTaskConfig(cfg), nil
}

func (d *DB) SaveBountyAutoTaskConfig(ctx context.Context, cfg BountyAutoTaskConfig) (BountyAutoTaskConfig, error) {
	cfg = normalizeBountyAutoTaskConfig(cfg)
	raw, err := json.Marshal(cfg)
	if err != nil {
		return cfg, err
	}
	return cfg, d.SetSettingContext(ctx, bountyAutoTaskSetting, string(raw))
}

type BountyAutoTaskCandidate struct {
	ProgramID    int64     `json:"program_id"`
	Name         string    `json:"name"`
	Provider     string    `json:"provider"`
	ExternalID   string    `json:"external_id"`
	Version      int       `json:"-"`
	ScopeIn      int       `json:"scope_in"`
	LastSyncedAt time.Time `json:"last_synced_at"`
}

// bountyAutoTaskEligible lists programs that the automatic launcher may turn
// into tasks: active bounty programs accepting submissions (or platforms that
// do not publish a submission state), with at least one in-scope asset, and
// without an existing task link.
// 自动建任务对 chaos 保持排除，这是**有意**的授权边界，不是数据限制：chaos 的
// domains 已经能提供 in-scope 一级域名（见 bounty/chaos.go），但那是聚合的第三方
// 项目，授权在原平台上。无人逐个确认就对这些域名批量建任务，等于绕过授权前提。
// 人工「一键建任务」不受此限——那里每个目标都由人点过一次。
const bountyAutoTaskEligible = ` FROM bounty_programs p
	LEFT JOIN bounty_program_tasks bt ON bt.program_id=p.id
	WHERE bt.task_id IS NULL
	  AND p.provider <> 'chaos'
	  AND p.sync_status='synced'
	  AND p.status='active'
	  AND p.submission_status IN ('accepting','unknown')
	  AND p.participation='open'
	  AND p.kind='bounty'
	  AND EXISTS (SELECT 1 FROM bounty_scopes s WHERE s.program_id=p.id AND s.stance='in')`

func (d *DB) ListBountyAutoTaskCandidates(ctx context.Context, limit int) ([]BountyAutoTaskCandidate, error) {
	if limit <= 0 {
		return []BountyAutoTaskCandidate{}, nil
	}
	rows, err := d.QueryContext(ctx, `SELECT p.id,p.name,p.provider,p.external_id,p.version,p.last_synced_at,
		(SELECT count(*) FROM bounty_scopes s WHERE s.program_id=p.id AND s.stance='in')`+bountyAutoTaskEligible+
		` ORDER BY p.last_synced_at DESC,p.id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []BountyAutoTaskCandidate{}
	for rows.Next() {
		var item BountyAutoTaskCandidate
		if err := rows.Scan(&item.ProgramID, &item.Name, &item.Provider, &item.ExternalID, &item.Version,
			&item.LastSyncedAt, &item.ScopeIn); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (d *DB) CountBountyAutoTaskCandidates(ctx context.Context) (int, error) {
	var count int
	err := d.QueryRowContext(ctx, `SELECT count(*)`+bountyAutoTaskEligible).Scan(&count)
	return count, err
}

func (d *DB) CountBountyProgramTasks(ctx context.Context) (int, error) {
	var count int
	err := d.QueryRowContext(ctx, `SELECT count(*) FROM bounty_program_tasks`).Scan(&count)
	return count, err
}

// BountyProgramTask returns the linked task id, or sql.ErrNoRows.
func (d *DB) BountyProgramTask(ctx context.Context, programID int64) (int64, error) {
	var taskID int64
	err := d.QueryRowContext(ctx, `SELECT task_id FROM bounty_program_tasks WHERE program_id=$1`, programID).Scan(&taskID)
	return taskID, err
}

// RecordBountyProgramTask links a program to its task. It reports false when a
// link already exists, which lets callers treat concurrent launches as a no-op.
func (d *DB) RecordBountyProgramTask(ctx context.Context, programID, taskID int64, version int, mode string) (bool, error) {
	if version < 1 {
		version = 1
	}
	if mode != "manual" {
		mode = "auto"
	}
	res, err := d.ExecContext(ctx, `INSERT INTO bounty_program_tasks (program_id,task_id,program_version,mode)
		VALUES ($1,$2,$3,$4) ON CONFLICT (program_id) DO NOTHING`, programID, taskID, version, mode)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}
