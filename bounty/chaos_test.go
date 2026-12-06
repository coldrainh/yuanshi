package bounty

import (
	"net/http"
	"testing"

	"github.com/coldrainh/yuanshi/db"
)

func TestChaosCatalogReadsPaidProgramMetadata(t *testing.T) {
	client := fixtureClient(t, db.BountyProviderChaos, "", func(r *http.Request) (int, string) {
		if r.URL.RequestURI() != "/dist/data.json?ref=main" || r.Header.Get("Accept") != "application/vnd.github.raw+json" {
			return 0, ""
		}
		return http.StatusOK, `{"programs":[
			{"name":"  Paid fixture  ","url":"https://sample.example/#/policy","bounty":true,"domains":["sample.example"]},
			{"name":"Disclosure fixture","url":"http://disclosure.example/policy","bounty":false,"swag":true}
		]}`
	})
	if err := client.TestConnection(t.Context()); err != nil {
		t.Fatal(err)
	}
	batch, err := client.FetchPrograms(t.Context())
	if err != nil || !batch.Complete || len(batch.Programs) != 1 || len(batch.Issues) != 1 {
		t.Fatalf("fetch Chaos: %+v, %v", batch, err)
	}
	snapshot := batch.Programs[0]
	program := snapshot.Program
	if program.Name != "Paid fixture" || program.URL != "https://sample.example/#/policy" || program.ExternalID != program.URL ||
		program.Kind != "bounty" || program.Visibility != "public" || program.Status != db.BountyUnknown ||
		program.SubmissionStatus != db.BountyUnknown || program.Participation != db.BountyUnknown ||
		program.PayoutMin != nil || program.PayoutMax != nil || snapshot.ScopeCode != "" {
		t.Fatalf("unexpected Chaos snapshot: %+v", snapshot)
	}
	// domains 是 Chaos 唯一能给出的范围来源，必须落成 in-scope 条目，否则目录
	// 建不出带目标的测试任务。
	if len(snapshot.Scopes) != 1 {
		t.Fatalf("expected one in-scope entry from domains: %+v", snapshot.Scopes)
	}
	scope := snapshot.Scopes[0]
	if scope.Item != "sample.example" || scope.AssetType != "domain" || scope.Stance != "in" ||
		scope.BountyEligible == nil || !*scope.BountyEligible {
		t.Fatalf("unexpected Chaos scope: %+v", scope)
	}
	if want := (db.BountySyncIssue{ExternalID: "http://disclosure.example/policy", State: "unavailable", Code: "no_bounty"}); batch.Issues[0] != want {
		t.Fatalf("unexpected exclusion: %+v", batch.Issues[0])
	}
}

func TestChaosRejectsIncompleteOrMalformedCatalog(t *testing.T) {
	for _, tt := range []struct{ name, body string }{
		{"missing list", `{}`},
		{"null list", `{"programs":null}`},
		{"missing reward", `{"programs":[{"name":"Fixture","url":"https://sample.example/"}]}`},
		{"invalid URL", `{"programs":[{"name":"Fixture","url":"javascript:void(0)","bounty":true}]}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := fixtureClient(t, db.BountyProviderChaos, "", func(*http.Request) (int, string) {
				return http.StatusOK, tt.body
			})
			batch, err := client.FetchPrograms(t.Context())
			if batch.Complete || ConnectionResult(err).Code != "bad_response" {
				t.Fatalf("expected incomplete batch and bad response: %+v, %v", batch, err)
			}
		})
	}
}

func TestChaosScopesSanitizeCatalogDomains(t *testing.T) {
	// 目录是公开众包的：出现过空串、重复、带路径的脏值。丢掉脏值而不是让整批
	// 同步判成 bad_response。
	scopes := chaosScopes([]string{"  Example.COM ", "example.com", "", "  ", "bad/path", "ok.example"}, true)
	if len(scopes) != 2 {
		t.Fatalf("expected 2 sanitized domains, got %+v", scopes)
	}
	if scopes[0].Item != "example.com" || scopes[1].Item != "ok.example" {
		t.Fatalf("unexpected items: %+v", scopes)
	}
	if scopes[0].AssetType != "domain" || scopes[0].Stance != "in" || scopes[0].BountyEligible == nil || !*scopes[0].BountyEligible {
		t.Fatalf("unexpected scope shape: %+v", scopes[0])
	}
	if got := chaosScopes(nil, true); got != nil {
		t.Fatalf("expected nil for empty domains, got %+v", got)
	}
	if got := chaosScopes([]string{"", "bad/path"}, true); got != nil {
		t.Fatalf("expected nil when every domain is junk, got %+v", got)
	}
}
