package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/coldrainh/yuanshi/db"
	"github.com/jackc/pgx/v5/pgconn"
)

type bountyCatalogFailureConnector struct {
	err error
}

func (c bountyCatalogFailureConnector) Connect(context.Context) (driver.Conn, error) {
	return nil, c.err
}

func (bountyCatalogFailureConnector) Driver() driver.Driver { return nil }

func TestBountyCatalogStorageFailureLogsSafeDiagnostics(t *testing.T) {
	const sensitive = "fixture-secret-in-database-error"
	connection := sql.OpenDB(bountyCatalogFailureConnector{err: &pgconn.PgError{
		Code: "42P01", Message: sensitive, Detail: sensitive,
	}})
	t.Cleanup(func() { _ = connection.Close() })
	s := &Server{m: &Manager{pg: &db.DB{DB: connection}}}
	logs := &logSinkT{cap: 20, out: io.Discard}
	previousWriter := log.Writer()
	log.SetOutput(logs)
	t.Cleanup(func() { log.SetOutput(previousWriter) })

	for _, tt := range []struct {
		operation string
		handler   http.HandlerFunc
	}{
		{"providers.list", s.listBountyProviders},
		{"programs.list", s.listBountyPrograms},
		{"programs.detail", s.getBountyProgram},
	} {
		t.Run(tt.operation, func(t *testing.T) {
			_, cursor := logs.recent(0, 0)
			r := httptest.NewRequest(http.MethodGet, "/api/bounty/?q="+sensitive, nil)
			r.SetPathValue("id", "1")
			w := httptest.NewRecorder()
			tt.handler(w, r)
			if w.Code != http.StatusInternalServerError || w.Header().Get("Cache-Control") != "no-store" ||
				!strings.Contains(w.Body.String(), `"code":"bounty_storage"`) {
				t.Fatalf("storage response: %d %s", w.Code, w.Body.String())
			}
			if strings.Contains(w.Body.String(), sensitive) {
				t.Fatal("storage response exposed the raw database error")
			}
			lines, _ := logs.recent(cursor, 0)
			found := false
			for _, line := range lines {
				if strings.Contains(line.Text, sensitive) {
					t.Fatal("log exposed database or request details")
				}
				if line.Tag == "bounty" && strings.Contains(line.Text, "operation="+tt.operation) &&
					strings.Contains(line.Text, "sqlstate=42P01") {
					found = true
				}
			}
			if !found {
				t.Fatal("missing catalog operation and SQLSTATE in the diagnostic log")
			}
		})
	}
}

func TestBountyRoutesRequireAuthentication(t *testing.T) {
	s := &Server{jwtKey: []byte("bounty-http-test-signing-key")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, "/api/bounty/providers"},
		{http.MethodPut, "/api/bounty/providers/intigriti"},
		{http.MethodDelete, "/api/bounty/providers/intigriti"},
		{http.MethodPost, "/api/bounty/providers/intigriti/test"},
		{http.MethodGet, "/api/bounty/programs"},
		{http.MethodGet, "/api/bounty/programs/1"},
		{http.MethodGet, "/api/bounty/programs/1/out-of-scope"},
		{http.MethodPost, "/api/bounty/programs/1/out-of-scope"},
		{http.MethodPut, "/api/bounty/programs/1/out-of-scope"},
		{http.MethodPost, "/api/bounty/programs/1/launch-task"},
		{http.MethodGet, "/api/bounty/auto-task"},
		{http.MethodPut, "/api/bounty/auto-task"},
		{http.MethodPost, "/api/bounty/auto-task/run"},
		{http.MethodPost, "/api/bounty/sync"},
	} {
		t.Run(route.method+route.path, func(t *testing.T) {
			unauthenticated := httptest.NewRecorder()
			h.ServeHTTP(unauthenticated, httptest.NewRequest(route.method, route.path, nil))
			if unauthenticated.Code != http.StatusUnauthorized {
				t.Fatalf("anonymous response: %d", unauthenticated.Code)
			}
			r := httptest.NewRequest(route.method, route.path, nil)
			r.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusServiceUnavailable || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), `"code":"bounty_storage"`) {
				t.Fatalf("registered route without storage: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestBuildBountyTaskRequestImportsScopes(t *testing.T) {
	noReward := false
	detail := db.BountyProgramDetail{
		BountyProgram: db.BountyProgram{Name: "Harbor Cloud", Provider: "hackerone", ExternalID: "harbor",
			URL: "https://hackerone.example/harbor", PolicyText: "No automated scanning."},
		Scopes: []db.BountyScope{
			{Item: "app.harbor.example", AssetType: "URL", Stance: "in", BountyEligible: &noReward},
			{Item: "10.20.30.0/24", AssetType: "CIDR", Stance: "out"},
			{Item: "Legacy iOS app", AssetType: "Mobile", Stance: "out"},
		},
	}
	req := buildBountyTaskRequest(detail, bountyTaskOverrides{WorkerCount: 4})
	if req.Name != "[Bounty] Harbor Cloud" || req.WorkerCount != 4 {
		t.Fatalf("identity: %+v", req)
	}
	if !strings.Contains(req.Description, "app.harbor.example [URL] (不计赏金)") ||
		!strings.Contains(req.Description, "项目链接：https://hackerone.example/harbor") {
		t.Fatalf("description: %q", req.Description)
	}
	if len(req.InterceptRules) != 1 || req.InterceptRules[0].Kind != "cidr" || req.InterceptRules[0].Action != "block" {
		t.Fatalf("intercept rules: %+v", req.InterceptRules)
	}
	if !strings.Contains(req.Remark, "非网络排除资产（请勿测试）：Legacy iOS app") ||
		!strings.Contains(req.Remark, "项目规则摘要：\nNo automated scanning.") {
		t.Fatalf("remark: %q", req.Remark)
	}
}

func TestChaosDomainsBecomeTaskScopeAndClearTheInScopeGuard(t *testing.T) {
	rewarded := true
	detail := db.BountyProgramDetail{
		BountyProgram: db.BountyProgram{
			Name: "Acme", Provider: db.BountyProviderChaos,
			ExternalID: "https://hackerone.example/acme", URL: "https://hackerone.example/acme",
		},
		Scopes: []db.BountyScope{
			{Item: "acme.example", AssetType: "domain", Stance: "in", BountyEligible: &rewarded},
			{Item: "acme-cdn.example", AssetType: "domain", Stance: "in", BountyEligible: &rewarded},
		},
	}
	if !bountyHasInScope(detail) {
		t.Fatal("chaos catalog domains must count as in-scope, otherwise one-click launch stays blocked")
	}
	req := buildBountyTaskRequest(detail, bountyTaskOverrides{})
	if !strings.Contains(req.Description, "授权范围（In Scope）：") ||
		!strings.Contains(req.Description, "- acme.example [domain]") ||
		!strings.Contains(req.Description, "- acme-cdn.example [domain]") {
		t.Fatalf("description: %q", req.Description)
	}
	if !strings.Contains(req.Description, "平台：chaos") {
		t.Fatalf("description must name the provider: %q", req.Description)
	}
	// 目录条目没有 out-of-scope 条目，就不得凭空造拦截规则。
	if len(req.InterceptRules) != 0 {
		t.Fatalf("unexpected intercept rules: %+v", req.InterceptRules)
	}
}

func TestBountyHasInScopeRejectsProgramsWithoutAssets(t *testing.T) {
	for _, tt := range []struct {
		name   string
		detail db.BountyProgramDetail
	}{
		{"no scopes", db.BountyProgramDetail{}},
		{"only out of scope", db.BountyProgramDetail{Scopes: []db.BountyScope{{Item: "x.example", Stance: "out"}}}},
		{"blank in-scope item", db.BountyProgramDetail{Scopes: []db.BountyScope{{Item: "   ", Stance: "in"}}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if bountyHasInScope(tt.detail) {
				t.Fatal("expected no usable in-scope asset")
			}
		})
	}
}
