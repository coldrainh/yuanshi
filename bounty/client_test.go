package bounty

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/coldrainh/yuanshi/db"
)

type catalogDoFunc func(*http.Request) (*http.Response, error)

func (f catalogDoFunc) Do(r *http.Request) (*http.Response, error) { return f(r) }

func TestIntigritiRecoversFromTransientCatalogRead(t *testing.T) {
	attempts := 0
	transport := catalogDoFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || r.URL.Path != "/external/researcher/v1/programs" {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		attempts++
		if attempts == 1 {
			return nil, io.ErrUnexpectedEOF
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"maxCount":0,"records":[]}`))}, nil
	})
	client := NewClient(db.BountyProvider{Provider: "intigriti", TokenSecret: "fixture"}, transport, "")
	batch, err := client.FetchPrograms(t.Context())
	if err != nil || !batch.Complete || attempts != 2 {
		t.Fatalf("sync after a transient read: complete=%t attempts=%d result=%+v", batch.Complete, attempts, ConnectionResult(err))
	}
}

func fixtureClient(t *testing.T, provider, authorization string, reply func(*http.Request) (int, string)) Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != authorization {
			t.Errorf("unexpected method or auth for %s", r.URL.Path)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		code, json := reply(r)
		if json == "" {
			t.Errorf("unexpected endpoint %s", r.URL.RequestURI())
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		fmt.Fprint(w, json)
	}))
	t.Cleanup(server.Close)
	return NewClient(db.BountyProvider{Provider: provider, TokenID: "id", TokenSecret: "fixture"}, server.Client(), server.URL)
}

func TestHackerOneCatalogAndScopePagination(t *testing.T) {
	client := fixtureClient(t, "hackerone", "Basic aWQ6Zml4dHVyZQ==", func(r *http.Request) (int, string) {
		page := r.URL.Query().Get("page[number]")
		switch r.URL.Path {
		case "/v1/hackers/programs":
			if r.URL.Query().Get("page[size]") == "1" {
				return 200, `{"data":[],"links":{}}`
			}
			if page == "1" {
				return 200, `{"data":[{"id":9,"attributes":{"handle":"fixture","name":"Catalog Program","currency":"usd","policy":"Policy","submission_state":"open","state":"public_mode","offers_bounties":true}}],"links":{"next":"https://pagination.example/ignored"}}`
			}
			if page == "2" {
				return 200, `{"data":[{"id":"unpaid","attributes":{"offers_bounties":false}},{"id":"not-confirmed","attributes":{}},{"id":10,"attributes":{"handle":"removed","name":"Invisible","offers_bounties":true}}],"links":{"next":null}}`
			}
		case "/v1/hackers/programs/fixture/structured_scopes":
			if page == "1" {
				return 200, `{"data":[{"attributes":{"asset_identifier":"docs.fixture.example","asset_type":"URL","eligible_for_submission":true,"eligible_for_bounty":false,"instruction":"No cash reward","updated_at":"2026-11-16T00:00:00Z"}}],"links":{"next":"ignored"}}`
			}
			if page == "2" {
				return 200, `{"data":[{"attributes":{"asset_identifier":"Fixture app","asset_type":"IOS_APP_STORE"}}],"links":{}}`
			}
		case "/v1/hackers/programs/removed/structured_scopes":
			return 404, `{"errors":[{"detail":"Not found"}]}`
		}
		return 0, ""
	})
	if err := client.TestConnection(t.Context()); err != nil {
		t.Fatal(err)
	}
	batch, err := client.FetchPrograms(t.Context())
	if err != nil || !batch.Complete || len(batch.Programs) != 1 || len(batch.Issues) != 3 {
		t.Fatalf("catalog results: %+v (%v)", batch, err)
	}
	item := batch.Programs[0]
	p := item.Program
	if p.ExternalID != "9" || p.SourceStatus != "public_mode" || p.SubmissionStatus != "accepting" || p.Visibility != "public" ||
		p.Status != "" || p.PolicyText != "Policy" || p.PayoutMin != nil || p.PayoutMax != nil || p.PlatformUpdatedAt == nil {
		t.Fatalf("program metadata: %+v", p)
	}
	if len(item.Scopes) != 2 || item.Scopes[0].Stance != "in" || item.Scopes[0].BountyEligible == nil || *item.Scopes[0].BountyEligible ||
		item.Scopes[1].Stance != "unknown" || item.Scopes[1].BountyEligible != nil || item.Scopes[1].SubmissionEligible != nil {
		t.Fatalf("unexpected scope eligibility: %+v", item.Scopes)
	}
	if !slices.Contains(batch.Issues, db.BountySyncIssue{ExternalID: "10", State: "unavailable", Code: "program_unavailable"}) {
		t.Fatalf("404 classification: %+v", batch.Issues)
	}
}

func TestIntigritiCatalogReadsOfficialRangesAndRules(t *testing.T) {
	client := fixtureClient(t, "intigriti", "Bearer fixture", func(r *http.Request) (int, string) {
		switch r.URL.Path {
		case "/v1/programs":
			switch r.URL.Query().Get("offset") {
			case "0":
				return 200, `{"maxCount":2,"records":[{"id":"p-one","name":"Acorn","status":{"value":"Open"},"type":{"value":"Bug Bounty"},"confidentialityLevel":{"value":"Invite Only"},"minBounty":{"value":125.5,"currency":"EUR"},"maxBounty":{"value":1000,"currency":"EUR"}}]}`
			case "1":
				return 200, `{"maxCount":2,"records":[{"id":"unpaid","name":"Disclosure","type":{"value":"Vulnerability Disclosure Program"}}]}`
			}
		case "/v1/programs/p-one":
			return 200, `{"id":"p-one","name":"Acorn","status":{"value":"Suspended"},"webLinks":{"detail":"https://acorn.example/research"},"domains":{"createdAt":1770000000,"content":[{"endpoint":"docs.acorn.example","type":{"value":"Domain"},"tier":{"value":"NoBounty"}},{"endpoint":"Legacy app","tier":{"value":"OutOfScope"}}]},"rulesOfEngagement":{"createdAt":1770001000000,"content":{"description":"Use the current program rules."}}}`
		}
		return 0, ""
	})
	if err := client.TestConnection(t.Context()); err != nil {
		t.Fatal(err)
	}
	batch, err := client.FetchPrograms(t.Context())
	if err != nil || !batch.Complete || len(batch.Programs) != 1 || len(batch.Issues) != 1 || batch.Issues[0].Code != "no_bounty" {
		t.Fatalf("catalog results: %+v (%v)", batch, err)
	}
	item := batch.Programs[0]
	p := item.Program
	if p.ExternalID != "p-one" || p.PayoutMin == nil || *p.PayoutMin != 125.5 || p.PayoutMax == nil || *p.PayoutMax != 1000 ||
		p.PayoutCurrency != "EUR" || p.Status != "paused" || p.SourceStatus != "Suspended" || p.Visibility != "private" ||
		p.Participation != "invitation" || p.SubmissionStatus != "paused" || p.PolicyText != "Use the current program rules." ||
		p.URL != "https://acorn.example/research" || p.PlatformUpdatedAt == nil || p.PlatformUpdatedAt.Unix() != 1770001000 {
		t.Fatalf("program metadata: %+v", p)
	}
	if len(item.Scopes) != 2 || item.Scopes[0].BountyEligible == nil || *item.Scopes[0].BountyEligible || item.Scopes[1].Stance != "out" ||
		item.Scopes[1].SubmissionEligible != nil || item.Scopes[1].BountyEligible != nil {
		t.Fatalf("source scopes: %+v", item.Scopes)
	}
}

func TestBugcrowdCatalogRewardsAndPermission(t *testing.T) {
	permission := fixtureClient(t, "bugcrowd", "Token id:fixture", func(*http.Request) (int, string) {
		return 403, `{"errors":[{"code":"forbidden","detail":"Needs read:engagement_list; token=fixture"}]}`
	})
	result := ConnectionResult(permission.TestConnection(t.Context()))
	if result.State != "permission" || result.Code != "insufficient_scope" || !strings.Contains(result.Message, "read:engagement_list") || strings.Contains(result.Message, "fixture") {
		t.Fatalf("permission response was not sanitized: %+v", result)
	}
	if batch, err := permission.FetchPrograms(t.Context()); err == nil || batch.Complete {
		t.Fatalf("forbidden is not a complete catalog: %+v (%v)", batch, err)
	}
	client := fixtureClient(t, "bugcrowd", "Token id:fixture", func(r *http.Request) (int, string) {
		switch r.URL.Path {
		case "/v1/engagements":
			switch r.URL.Query().Get("offset") {
			case "0":
				return 200, `{"data":[{"id":"eng-1","attributes":{"code":"catalog","state":"in_progress","name":"Catalog","engagement_type":"bug_bounty"}}],"pagination":{"has_more":true}}`
			case "1":
				return 200, `{"data":[{"id":"eng-2","attributes":{"state":"in_progress_paused","name":"Paused"}},{"id":"eng-3","attributes":{"name":"Unpublished"}}],"pagination":{"has_more":false}}`
			}
		case "/v1/engagements/eng-1/scope":
			return 200, `{"engagement_id":"eng-1","last_updated_at":"2026-11-18T00:00:00Z","in_scope":[{"type":"website","value":"catalog.example","description":"Policy note","reward_range":{"p1":{"min_cents":30000,"max_cents":56789},"p2":{"min_cents":1000,"max_cents":30000}}},{"value":"docs.catalog.example","type":"website"}],"out_of_scope":[{"type":"mobile","value":"Old app","reason":"Retired"}],"vrt_version":"1.14","vrt_exclusions":[{"exclusion_type":"conditional","notes":"Read the full engagement brief."}]}`
		case "/v1/engagements/eng-2/scope":
			return 200, `{"engagement_id":"eng-2","in_scope":[{"type":"website","value":"REDACTED"}],"out_of_scope":[]}`
		case "/v1/engagements/eng-3/scope":
			return 404, `{"code":"scope_not_published"}`
		}
		return 0, ""
	})
	batch, err := client.FetchPrograms(t.Context())
	if err != nil || !batch.Complete || len(batch.Programs) != 1 || len(batch.Issues) != 2 {
		t.Fatalf("catalog results: %+v (%v)", batch, err)
	}
	item := batch.Programs[0]
	p := item.Program
	if p.PayoutMin == nil || *p.PayoutMin != 10 || p.PayoutMax == nil || *p.PayoutMax != 567.89 || p.PayoutCurrency != "" ||
		p.Status != "active" || p.SourceStatus != "in_progress" || p.Kind != "bounty" || p.SubmissionStatus != "accepting" || p.PlatformUpdatedAt == nil ||
		!strings.Contains(p.PolicyText, "Read the full engagement brief.") {
		t.Fatalf("program metadata: %+v", p)
	}
	if len(item.Scopes) != 3 || item.Scopes[0].BountyEligible == nil || !*item.Scopes[0].BountyEligible || item.Scopes[1].BountyEligible != nil || item.Scopes[2].Stance != "out" {
		t.Fatalf("source scopes: %+v", item.Scopes)
	}
	if batch.Issues[0].Code != "scope_unavailable" || batch.Issues[1].Code != "scope_not_published" || batch.Issues[1].State != "error" {
		t.Fatalf("scope issues: %+v", batch.Issues)
	}
}
