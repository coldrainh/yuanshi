package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"unicode"

	"github.com/coldrainh/yuanshi/bounty"
	"github.com/coldrainh/yuanshi/db"
	"github.com/jackc/pgx/v5/pgconn"
)

var bountyProviderNames = [...]string{"intigriti", "hackerone", "bugcrowd", db.BountyProviderChaos}

func (s *Server) bountyDB(w http.ResponseWriter) *db.DB {
	w.Header().Set("Cache-Control", "no-store")
	if s.m == nil || s.m.PG() == nil {
		writeProductError(w, http.StatusServiceUnavailable, "bounty_storage", "Bounty storage is unavailable.", nil)
		return nil
	}
	return s.m.PG()
}

func writeBountyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeProductError(w, http.StatusNotFound, "bounty_not_found", "The bounty record was not found.", nil)
	case errors.Is(err, db.ErrBountyCredentialRequired):
		writeProductError(w, http.StatusBadRequest, "bounty_token_required", "A token is required to configure this platform.", nil)
	case errors.Is(err, db.ErrBountyProviderChanged):
		writeProductError(w, http.StatusConflict, "bounty_provider_changed", "The platform configuration or sync changed. Reload and retry.", nil)
	default:
		writeProductError(w, http.StatusInternalServerError, "bounty_storage", "The bounty data could not be saved or read.", nil)
	}
}

func writeBountyCatalogReadError(w http.ResponseWriter, operation string, err error) {
	if !errors.Is(err, sql.ErrNoRows) && !errors.Is(err, context.Canceled) {
		// PostgreSQL error messages can contain query values and credentials.
		state := "-"
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr != nil && len(pgErr.Code) == 5 && !strings.ContainsFunc(pgErr.Code, func(r rune) bool {
			return !(r >= '0' && r <= '9' || r >= 'A' && r <= 'Z')
		}) {
			state = pgErr.Code
		}
		log.Printf("[bounty] catalog read failed operation=%s error_type=%T sqlstate=%s", operation, err, state)
	}
	writeBountyError(w, err)
}

func bountyProviderParam(w http.ResponseWriter, value string) bool {
	if !db.IsBountyProvider(value) {
		writeProductError(w, http.StatusBadRequest, "bounty_unknown_provider", "Unknown bounty platform.", nil)
		return false
	}
	return true
}

func bountyCredentialProviderParam(w http.ResponseWriter, value string) bool {
	if value == db.BountyProviderChaos {
		writeProductError(w, http.StatusBadRequest, "bounty_public_source", "This public catalog is available without API credentials.", nil)
		return false
	}
	return bountyProviderParam(w, value)
}

func bountyIDParam(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeProductError(w, http.StatusBadRequest, "bounty_invalid_request", "Invalid bounty record ID.", nil)
		return 0, false
	}
	return id, true
}

func readBountyJSON(w http.ResponseWriter, r *http.Request, value any, allowEmpty bool) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	err := decoder.Decode(value)
	if err == nil {
		var extra any
		if errors.Is(decoder.Decode(&extra), io.EOF) {
			return true
		}
	}
	if allowEmpty && errors.Is(err, io.EOF) {
		return true
	}
	writeProductError(w, http.StatusBadRequest, "bounty_invalid_request", "Invalid bounty request.", nil)
	return false
}

func (s *Server) listBountyProviders(w http.ResponseWriter, r *http.Request) {
	pg := s.bountyDB(w)
	if pg == nil {
		return
	}
	configured, err := pg.ListBountyProviders(r.Context())
	if err != nil {
		writeBountyCatalogReadError(w, "providers.list", err)
		return
	}
	byName := make(map[string]db.BountyProvider, len(configured))
	for _, p := range configured {
		byName[p.Provider] = p
	}
	items := make([]db.BountyProvider, 0, len(bountyProviderNames))
	for _, name := range bountyProviderNames {
		p, found := byName[name]
		if !found {
			p = db.BountyProvider{Provider: name, ConnectionState: "unchecked"}
		}
		items = append(items, p)
	}
	writeJSON(w, http.StatusOK, map[string]any{"providers": items})
}

func (s *Server) putBountyProvider(w http.ResponseWriter, r *http.Request) {
	pg, name := s.bountyDB(w), r.PathValue("provider")
	if pg == nil || !bountyCredentialProviderParam(w, name) {
		return
	}
	var body struct {
		TokenID     string `json:"token_id"`
		TokenSecret string `json:"token_secret"`
	}
	if !readBountyJSON(w, r, &body, false) {
		return
	}
	body.TokenID, body.TokenSecret = strings.TrimSpace(body.TokenID), strings.TrimSpace(body.TokenSecret)
	if name == "intigriti" {
		body.TokenID = ""
	} else if body.TokenID == "" {
		writeProductError(w, http.StatusBadRequest, "bounty_identifier_required", "The API token identifier is required.", nil)
		return
	}
	if len(body.TokenID) > 512 || len(body.TokenSecret) > 16*1024 || strings.Contains(body.TokenID, ":") ||
		strings.IndexFunc(body.TokenID, unicode.IsControl) >= 0 || strings.IndexFunc(body.TokenSecret, unicode.IsControl) >= 0 {
		writeProductError(w, http.StatusBadRequest, "bounty_invalid_credentials", "The API credentials are invalid.", nil)
		return
	}
	config, err := pg.SaveBountyProvider(r.Context(), name, body.TokenID, body.TokenSecret)
	if err != nil {
		writeBountyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, config)
}

func (s *Server) deleteBountyProvider(w http.ResponseWriter, r *http.Request) {
	pg, name := s.bountyDB(w), r.PathValue("provider")
	if pg == nil || !bountyCredentialProviderParam(w, name) {
		return
	}
	if err := pg.DeleteBountyProvider(r.Context(), name); err != nil {
		writeBountyError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) testBountyProvider(w http.ResponseWriter, r *http.Request) {
	pg, name := s.bountyDB(w), r.PathValue("provider")
	if pg == nil || !bountyProviderParam(w, name) {
		return
	}
	config, err := pg.BountyCredentials(r.Context(), name)
	if errors.Is(err, sql.ErrNoRows) {
		writeProductError(w, http.StatusBadRequest, "bounty_not_configured", "Configure this bounty platform first.", nil)
		return
	}
	if err != nil {
		writeBountyError(w, err)
		return
	}
	client := bounty.NewClient(config, nil, "")
	result := bounty.ConnectionResult(client.TestConnection(r.Context()))
	config, err = pg.SetBountyConnection(r.Context(), config, result)
	if err != nil {
		writeBountyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, config)
}

func (s *Server) syncBounty(w http.ResponseWriter, r *http.Request) {
	pg := s.bountyDB(w)
	if pg == nil {
		return
	}
	var body struct {
		Provider string `json:"provider"`
	}
	if !readBountyJSON(w, r, &body, true) || (body.Provider != "" && !bountyProviderParam(w, body.Provider)) {
		return
	}
	if !s.bountySyncMu.TryLock() {
		writeProductError(w, http.StatusConflict, "bounty_sync_busy", "A bounty sync is already running.", nil)
		return
	}
	defer s.bountySyncMu.Unlock()

	summaries := []db.BountySyncSummary{}
	includeAutoTask := false
	for _, name := range bountyProviderNames {
		if body.Provider != "" && body.Provider != name {
			continue
		}
		config, err := pg.BeginBountySync(r.Context(), name)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			writeBountyError(w, err)
			return
		}
		batch, fetchErr := bounty.NewClient(config, nil, "").FetchPrograms(r.Context())
		batch.Connection = bounty.ConnectionResult(fetchErr)
		summary, err := pg.ApplyBountyBatch(r.Context(), config, batch)
		if errors.Is(err, db.ErrBountyProviderChanged) {
			summary = db.BountySyncSummary{Provider: name, State: "error", Code: "provider_changed"}
		} else if err != nil {
			writeBountyError(w, err)
			return
		}
		summaries = append(summaries, summary)
		// chaos 不进自动建任务(见 db/bounty_tasks.go 的 bountyAutoTaskEligible)。
		includeAutoTask = includeAutoTask || name != db.BountyProviderChaos
	}
	if len(summaries) == 0 {
		writeProductError(w, http.StatusBadRequest, "bounty_not_configured", "Configure a bounty platform first.", nil)
		return
	}
	response := map[string]any{"providers": summaries}
	if !includeAutoTask {
		writeJSON(w, http.StatusOK, response)
		return
	}
	if cfg, err := pg.BountyAutoTaskConfig(r.Context()); err != nil {
		log.Printf("[bounty] auto task config unavailable after sync: %v", err)
	} else if cfg.Enabled {
		s.bountyTaskMu.Lock()
		auto, err := s.runBountyAutoTasks(r.Context(), pg, cfg)
		s.bountyTaskMu.Unlock()
		if err != nil {
			log.Printf("[bounty] auto task run after sync failed: %v", err)
			auto = bountyAutoTaskRun{Enabled: true, Tasks: []bountyAutoTaskCreated{}, Errors: []string{err.Error()}}
		}
		response["auto_task"] = auto
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) listBountyPrograms(w http.ResponseWriter, r *http.Request) {
	pg := s.bountyDB(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	filters := db.BountyProgramFilter{Q: q.Get("q"), Provider: q.Get("provider"), Status: q.Get("status"),
		SubmissionStatus: q.Get("submission_status"), Visibility: q.Get("visibility"), Participation: q.Get("participation"),
		Kind: q.Get("kind"), Currency: strings.ToUpper(q.Get("currency")), SyncStatus: q.Get("sync_status"),
		View: q.Get("view"), Sort: q.Get("sort")}
	if filters.Provider != "" && !bountyProviderParam(w, filters.Provider) {
		return
	}
	items, counts, err := pg.ListBountyPrograms(r.Context(), filters)
	if err != nil {
		writeBountyCatalogReadError(w, "programs.list", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"programs": items, "counts": counts})
}

func (s *Server) getBountyProgram(w http.ResponseWriter, r *http.Request) {
	pg := s.bountyDB(w)
	if pg == nil {
		return
	}
	id, ok := bountyIDParam(w, r)
	if !ok {
		return
	}
	detail, err := pg.BountyProgramDetail(r.Context(), id)
	if err != nil {
		writeBountyCatalogReadError(w, "programs.detail", err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

// bountyHasInScope reports whether the program exposes at least one in-scope asset
// to test. A task built without one has no target at all: the agent gets an empty
// scope and the description degrades to "请结合项目规则进行测试".
func bountyHasInScope(detail db.BountyProgramDetail) bool {
	for _, sc := range detail.Scopes {
		if sc.Stance == "in" && strings.TrimSpace(sc.Item) != "" {
			return true
		}
	}
	return false
}

func bountyScopeToBlockRule(scope db.BountyScope) (taskInterceptRuleReq, bool) {
	item := strings.TrimSpace(scope.Item)
	if item == "" {
		return taskInterceptRuleReq{}, false
	}
	note := fmt.Sprintf("Bounty out-of-scope (%s)", scope.AssetType)
	if scope.Note != "" {
		note += ": " + scope.Note
	}
	if net.ParseIP(item) != nil {
		return taskInterceptRuleReq{Enabled: true, Action: "block", Kind: "exact_ip", Pattern: item, Note: note}, true
	}
	if _, _, err := net.ParseCIDR(item); err == nil {
		return taskInterceptRuleReq{Enabled: true, Action: "block", Kind: "cidr", Pattern: item, Note: note}, true
	}
	lower := strings.ToLower(item)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		kind := "exact_url"
		if strings.Contains(item, "*") {
			kind = "fuzzy_url"
		}
		return taskInterceptRuleReq{Enabled: true, Action: "block", Kind: kind, Pattern: item, Note: note}, true
	}
	if strings.Contains(item, ".") && !strings.ContainsAny(item, " \t\r\n") {
		kind := "exact_domain"
		if strings.Contains(item, "*") {
			kind = "fuzzy_domain"
		}
		return taskInterceptRuleReq{Enabled: true, Action: "block", Kind: kind, Pattern: item, Note: note}, true
	}
	return taskInterceptRuleReq{}, false
}

type bountyTaskOverrides struct {
	Name          string
	Description   string
	Goal          string
	Remark        string
	LLMProfileID  *int64
	LLMProfileIDs []int64
	WorkerCount   int
}

// buildBountyTaskRequest turns a program's scopes into a task request: in-scope
// assets become the task brief, out-of-scope network assets become intercept
// block rules, and the remaining exclusions plus the policy go into the remark.
func buildBountyTaskRequest(detail db.BountyProgramDetail, o bountyTaskOverrides) createTaskReq {
	var inItems []string
	var rules []taskInterceptRuleReq
	var nonNetworkOut []string
	for _, sc := range detail.Scopes {
		switch sc.Stance {
		case "in":
			line := sc.Item
			if sc.AssetType != "" && sc.AssetType != db.BountyUnknown {
				line += " [" + sc.AssetType + "]"
			}
			if sc.BountyEligible != nil && !*sc.BountyEligible {
				line += " (不计赏金)"
			}
			inItems = append(inItems, line)
		case "out":
			if rule, ok := bountyScopeToBlockRule(sc); ok {
				rules = append(rules, rule)
			} else if strings.TrimSpace(sc.Item) != "" {
				nonNetworkOut = append(nonNetworkOut, sc.Item)
			}
		}
	}

	name := strings.TrimSpace(o.Name)
	if name == "" {
		name = fmt.Sprintf("[Bounty] %s", detail.Name)
	}
	desc := strings.TrimSpace(o.Description)
	if desc == "" {
		var b strings.Builder
		fmt.Fprintf(&b, "赏金项目：%s（平台：%s，ID：%s）\n", detail.Name, detail.Provider, detail.ExternalID)
		if detail.URL != "" {
			fmt.Fprintf(&b, "项目链接：%s\n", detail.URL)
		}
		if len(inItems) > 0 {
			b.WriteString("授权范围（In Scope）：\n")
			for _, item := range inItems {
				b.WriteString("- " + item + "\n")
			}
		} else {
			b.WriteString("授权范围：暂未提供结构化范围条目，请结合项目规则进行测试。\n")
		}
		desc = strings.TrimSpace(b.String())
	}
	goal := strings.TrimSpace(o.Goal)
	if goal == "" {
		goal = "围绕赏金项目授权范围开展漏洞挖掘与安全测试，严格遵守排除范围与平台规则。"
	}

	var remarkParts []string
	if rmk := strings.TrimSpace(o.Remark); rmk != "" {
		remarkParts = append(remarkParts, rmk)
	}
	if len(nonNetworkOut) > 0 {
		remarkParts = append(remarkParts, "非网络排除资产（请勿测试）："+strings.Join(nonNetworkOut, ", "))
	}
	if pol := strings.TrimSpace(detail.PolicyText); pol != "" {
		remarkParts = append(remarkParts, "项目规则摘要：\n"+pol)
	}

	return createTaskReq{
		Name:          name,
		Description:   desc,
		Goal:          goal,
		LLMProfileID:  o.LLMProfileID,
		LLMProfileIDs: o.LLMProfileIDs,
		WorkerCount:   o.WorkerCount,
		// 备注截断预算必须扣除截断标记，否则截断后长度超过 normalizeRemark 的上限，
		// 任务创建会被拒（见 server/mcp_server.go 的 remarkTruncateBudget 注释）。
		Remark:         truncateRunes(strings.Join(remarkParts, "\n\n"), remarkTruncateBudget()),
		InterceptRules: rules,
	}
}

func (s *Server) recordBountyProgramTask(ctx context.Context, pg *db.DB, programID int64, task *Task, version int, mode string) {
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		log.Printf("[bounty] program %d: task id %q is not numeric: %v", programID, task.ID, err)
		return
	}
	recorded, err := pg.RecordBountyProgramTask(ctx, programID, taskID, version, mode)
	if err != nil {
		log.Printf("[bounty] program %d: link task %d failed: %v", programID, taskID, err)
		return
	}
	if !recorded {
		log.Printf("[bounty] program %d was already linked; task %d left unlinked", programID, taskID)
	}
}

func (s *Server) launchBountyTask(w http.ResponseWriter, r *http.Request) {
	pg := s.bountyDB(w)
	if pg == nil {
		return
	}
	id, ok := bountyIDParam(w, r)
	if !ok {
		return
	}
	var body struct {
		Name          string  `json:"name"`
		Description   string  `json:"description"`
		Goal          string  `json:"goal"`
		LLMProfileID  *int64  `json:"llm_profile_id"`
		LLMProfileIDs []int64 `json:"llm_profile_ids"`
		WorkerCount   int     `json:"worker_count"`
		Remark        string  `json:"remark"`
	}
	if !readBountyJSON(w, r, &body, true) {
		return
	}

	// Serialize with the automatic launcher so one program cannot get two tasks.
	s.bountyTaskMu.Lock()
	defer s.bountyTaskMu.Unlock()

	if taskID, err := pg.BountyProgramTask(r.Context(), id); err == nil {
		writeProductError(w, http.StatusConflict, "bounty_task_exists",
			"A task was already launched for this bounty program.", map[string]any{"task_id": taskID})
		return
	} else if !errors.Is(err, sql.ErrNoRows) {
		writeBountyError(w, err)
		return
	}
	detail, err := pg.BountyProgramDetail(r.Context(), id)
	if err != nil {
		writeBountyError(w, err)
		return
	}
	if !bountyHasInScope(detail) {
		// 没有 in-scope 资产就没有可测目标,建出来是个空任务。所有 provider 一致适用:
		// Chaos 里 domains 为空、其它平台里被整条排除的项目都会走到这里。
		writeProductError(w, http.StatusBadRequest, "bounty_no_scope",
			"This program has no in-scope assets in the catalog.", nil)
		return
	}
	task, taskErr := s.createTaskFromRequest(buildBountyTaskRequest(detail, bountyTaskOverrides{
		Name: body.Name, Description: body.Description, Goal: body.Goal, Remark: body.Remark,
		LLMProfileID: body.LLMProfileID, LLMProfileIDs: body.LLMProfileIDs, WorkerCount: body.WorkerCount,
	}))
	if taskErr != nil {
		writeErr(w, taskErr.Status, taskErr.Msg)
		return
	}
	s.recordBountyProgramTask(r.Context(), pg, id, task, detail.Version, "manual")
	writeJSON(w, http.StatusCreated, task)
}

type bountyAutoTaskCreated struct {
	ProgramID   int64  `json:"program_id"`
	ProgramName string `json:"program_name"`
	TaskID      int64  `json:"task_id"`
}

type bountyAutoTaskRun struct {
	Enabled bool                    `json:"enabled"`
	Pending int                     `json:"pending"`
	Created int                     `json:"created"`
	Tasks   []bountyAutoTaskCreated `json:"tasks"`
	Errors  []string                `json:"errors"`
}

// runBountyAutoTasks creates at most cfg.MaxPerRun tasks for eligible programs
// that do not have a task yet. Callers must hold bountyTaskMu or be the sync
// handler (which serializes on bountySyncMu) to avoid duplicate launches.
func (s *Server) runBountyAutoTasks(ctx context.Context, pg *db.DB, cfg db.BountyAutoTaskConfig) (bountyAutoTaskRun, error) {
	result := bountyAutoTaskRun{Enabled: cfg.Enabled, Tasks: []bountyAutoTaskCreated{}, Errors: []string{}}
	pending, err := pg.CountBountyAutoTaskCandidates(ctx)
	if err != nil {
		return result, err
	}
	result.Pending = pending
	if !cfg.Enabled {
		return result, nil
	}
	candidates, err := pg.ListBountyAutoTaskCandidates(ctx, cfg.MaxPerRun)
	if err != nil {
		return result, err
	}
	for _, candidate := range candidates {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		detail, err := pg.BountyProgramDetail(ctx, candidate.ProgramID)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", candidate.Name, err))
			continue
		}
		req := buildBountyTaskRequest(detail, bountyTaskOverrides{
			LLMProfileID: cfg.LLMProfileID, WorkerCount: cfg.WorkerCount,
		})
		task, taskErr := s.createTaskFromRequest(req)
		if taskErr != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %s", candidate.Name, taskErr.Msg))
			continue
		}
		taskID, err := strconv.ParseInt(task.ID, 10, 64)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: invalid task id", candidate.Name))
			continue
		}
		recorded, err := pg.RecordBountyProgramTask(ctx, candidate.ProgramID, taskID, detail.Version, "auto")
		if err != nil {
			log.Printf("[bounty] auto task %d created but not linked to program %d: %v", taskID, candidate.ProgramID, err)
			result.Errors = append(result.Errors, fmt.Sprintf("%s: link failed", candidate.Name))
		} else if !recorded {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: already linked", candidate.Name))
			continue
		}
		result.Tasks = append(result.Tasks, bountyAutoTaskCreated{
			ProgramID: candidate.ProgramID, ProgramName: candidate.Name, TaskID: taskID,
		})
	}
	result.Created = len(result.Tasks)
	return result, nil
}

func (s *Server) bountyAutoTaskState(ctx context.Context, pg *db.DB) (map[string]any, error) {
	cfg, err := pg.BountyAutoTaskConfig(ctx)
	if err != nil {
		return nil, err
	}
	pending, err := pg.CountBountyAutoTaskCandidates(ctx)
	if err != nil {
		return nil, err
	}
	created, err := pg.CountBountyProgramTasks(ctx)
	if err != nil {
		return nil, err
	}
	return map[string]any{"config": cfg, "pending": pending, "created": created}, nil
}

func (s *Server) getBountyAutoTask(w http.ResponseWriter, r *http.Request) {
	pg := s.bountyDB(w)
	if pg == nil {
		return
	}
	state, err := s.bountyAutoTaskState(r.Context(), pg)
	if err != nil {
		writeBountyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, state)
}

func (s *Server) putBountyAutoTask(w http.ResponseWriter, r *http.Request) {
	pg := s.bountyDB(w)
	if pg == nil {
		return
	}
	var body db.BountyAutoTaskConfig
	if !readBountyJSON(w, r, &body, false) {
		return
	}
	if body.MaxPerRun < 1 || body.MaxPerRun > db.MaxBountyAutoTaskMaxPerRun {
		writeProductError(w, http.StatusBadRequest, "bounty_invalid_request",
			fmt.Sprintf("max_per_run must be between 1 and %d.", db.MaxBountyAutoTaskMaxPerRun), nil)
		return
	}
	if body.WorkerCount < 0 || body.WorkerCount > db.MaxTaskWorkerCount {
		writeProductError(w, http.StatusBadRequest, "bounty_invalid_request",
			fmt.Sprintf("worker_count must be between 0 and %d.", db.MaxTaskWorkerCount), nil)
		return
	}
	if body.LLMProfileID != nil {
		if err := s.validateTaskProfileIDs([]int64{*body.LLMProfileID}); err != nil {
			writeProductError(w, http.StatusBadRequest, "bounty_invalid_request", err.Error(), nil)
			return
		}
	}
	if _, err := pg.SaveBountyAutoTaskConfig(r.Context(), body); err != nil {
		writeBountyError(w, err)
		return
	}
	state, err := s.bountyAutoTaskState(r.Context(), pg)
	if err != nil {
		writeBountyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, state)
}

func (s *Server) runBountyAutoTask(w http.ResponseWriter, r *http.Request) {
	pg := s.bountyDB(w)
	if pg == nil {
		return
	}
	s.bountyTaskMu.Lock()
	defer s.bountyTaskMu.Unlock()
	cfg, err := pg.BountyAutoTaskConfig(r.Context())
	if err != nil {
		writeBountyError(w, err)
		return
	}
	result, err := s.runBountyAutoTasks(r.Context(), pg, cfg)
	if err != nil {
		writeBountyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}
