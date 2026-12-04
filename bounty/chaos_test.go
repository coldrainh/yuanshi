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
		program.PayoutMin != nil || program.PayoutMax != nil || len(snapshot.Scopes) != 0 || snapshot.ScopeCode != "" {
		t.Fatalf("unexpected Chaos snapshot: %+v", snapshot)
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
