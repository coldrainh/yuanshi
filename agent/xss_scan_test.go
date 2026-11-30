package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/rscan/model"
)

func TestHostOfURL(t *testing.T) {
	cases := []struct {
		in   string
		host string
		ok   bool
	}{
		{"https://example.com/page?x=1", "example.com", true},
		{"http://a.example.com:8080/x", "a.example.com", true},
		{"https://Example.COM/", "example.com", true},
		{"ftp://example.com", "", false},
		{"not a url", "", false},
	}
	for _, c := range cases {
		host, err := hostOfURL(c.in)
		if (err == nil) != c.ok || host != c.host {
			t.Errorf("hostOfURL(%q) = (%q, %v), want (%q, ok=%v)", c.in, host, err, c.host, c.ok)
		}
	}
}

func TestHostInScopes(t *testing.T) {
	scopes := []db.TaskScope{
		{Kind: "root_domain", Domain: "example.com"},
		{Kind: "subdomain", Domain: "api.example.com"},
		{Kind: "cidr", Net: "10.0.0.0/24"},
	}
	cases := []struct {
		host string
		want bool
	}{
		{"example.com", true},
		{"www.example.com", true},
		{"api.example.com", true},
		{"api.example.com:8080", true},
		{"evil.com", false},
		{"example.com.evil.com", false},
		{"10.0.0.5", true},
		{"10.0.1.5", false},
	}
	for _, c := range cases {
		if got := hostInScopes(c.host, scopes); got != c.want {
			t.Errorf("hostInScopes(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func TestXSSSeverity(t *testing.T) {
	if xssSeverity(model.SevCritical) != "critical" || xssSeverity(model.SevHigh) != "high" ||
		xssSeverity(model.SevMedium) != "medium" || xssSeverity(model.SevLow) != "low" ||
		xssSeverity(model.SevInfo) != "low" {
		t.Fatal("severity mapping mismatch")
	}
}

func TestXSSFindingMapping(t *testing.T) {
	f := &model.Finding{
		Kind:       model.KindReflected,
		Severity:   model.SevHigh,
		Confidence: model.ConfInjectable,
		URL:        "https://example.com/search",
		Param:      "q",
		Context:    model.CtxHTMLText,
		Evidence:   "probe echoed",
		Kept:       "<>\"'",
		Filtered:   "& -> &amp;",
		Suggested:  []string{"<img src=x onerror=alert(1)>"},
		CURL:       "curl 'https://example.com/search?q=...'",
	}
	name := xssFindingName(f)
	if !strings.Contains(name, "反射型") || !strings.Contains(name, "q") {
		t.Errorf("name = %q", name)
	}
	summary := xssFindingSummary(f)
	if !strings.Contains(summary, "q") || !strings.Contains(summary, "injectable") {
		t.Errorf("summary = %q", summary)
	}
	evidence := xssFindingEvidence(f)
	for _, want := range []string{"probe echoed", "回显上下文", "<>\"'", "建议载荷", "复现"} {
		if !strings.Contains(evidence, want) {
			t.Errorf("evidence missing %q:\n%s", want, evidence)
		}
	}
}
