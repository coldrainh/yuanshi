package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/bounty"
	"github.com/Autumn-27/artex/db"
)

var bountyProviderNames = [...]string{"intigriti", "hackerone", "bugcrowd"}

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

func bountyProviderParam(w http.ResponseWriter, value string) bool {
	if !db.IsBountyProvider(value) {
		writeProductError(w, http.StatusBadRequest, "bounty_unknown_provider", "Unknown bounty platform.", nil)
		return false
	}
	return true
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
		writeBountyError(w, err)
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
	if pg == nil || !bountyProviderParam(w, name) {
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
	if pg == nil || !bountyProviderParam(w, name) {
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
	}
	if len(summaries) == 0 {
		writeProductError(w, http.StatusBadRequest, "bounty_not_configured", "Configure a bounty platform first.", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"providers": summaries})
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
		writeBountyError(w, err)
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
		writeBountyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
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
	detail, err := pg.BountyProgramDetail(r.Context(), id)
	if err != nil {
		writeBountyError(w, err)
		return
	}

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

	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = fmt.Sprintf("[Bounty] %s", detail.Name)
	}
	desc := strings.TrimSpace(body.Description)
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
	goal := strings.TrimSpace(body.Goal)
	if goal == "" {
		goal = "围绕赏金项目授权范围开展漏洞挖掘与安全测试，严格遵守排除范围与平台规则。"
	}

	var remarkParts []string
	if rmk := strings.TrimSpace(body.Remark); rmk != "" {
		remarkParts = append(remarkParts, rmk)
	}
	if len(nonNetworkOut) > 0 {
		remarkParts = append(remarkParts, "非网络排除资产（请勿测试）："+strings.Join(nonNetworkOut, ", "))
	}
	if pol := strings.TrimSpace(detail.PolicyText); pol != "" {
		remarkParts = append(remarkParts, "项目规则摘要：\n"+pol)
	}
	remark := truncateRunes(strings.Join(remarkParts, "\n\n"), 2000)

	task, taskErr := s.createTaskFromRequest(createTaskReq{
		Name:           name,
		Description:    desc,
		Goal:           goal,
		LLMProfileID:   body.LLMProfileID,
		LLMProfileIDs:  body.LLMProfileIDs,
		WorkerCount:    body.WorkerCount,
		Remark:         remark,
		InterceptRules: rules,
	})
	if taskErr != nil {
		writeErr(w, taskErr.Status, taskErr.Msg)
		return
	}
	writeJSON(w, http.StatusCreated, task)
}
