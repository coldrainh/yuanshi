package bounty

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestIntigritiPublicProgramURL(t *testing.T) {
	const canonical = "https://app.intigriti.com/programs/acorn/portal/detail"
	for _, input := range []string{
		canonical,
		canonical + "/?mode=preview#scope",
		"https://app.intigriti.com/auth/dashboard?redirect=%2Fprograms%2Facorn%2Fportal%2Fdetail",
	} {
		if actual := IntigritiPublicProgramURL(input); actual != canonical {
			t.Fatalf("source %q: got %q", input, actual)
		}
	}
	for _, input := range []string{
		"https://app.intigriti.com.example/programs/acorn/portal/detail",
		"https://app.intigriti.com:8443/programs/acorn/portal/detail",
		"http://app.intigriti.com/programs/acorn/portal/detail",
		"https://user@app.intigriti.com/programs/acorn/portal/detail",
		"https://app.intigriti.com/auth/dashboard?redirect=//example.com/programs/acorn/portal/detail",
		"https://app.intigriti.com/auth/dashboard?redirect=/programs/acorn/../detail",
		"https://app.intigriti.com/programs/acorn/portal/updates",
	} {
		if actual := IntigritiPublicProgramURL(input); actual != "" {
			t.Fatalf("unexpected canonical URL %q for %q", actual, input)
		}
	}
}

const publicPolicyFixture = `<!doctype html><html><body>
<div class="asset-details"><span>Out of scope</span><p>Asset label</p></div>
<lib-researcher-program-detail-box>
  <div class="detail-header"><span>Out of scope</span></div>
  <div class="detail-content"><lib-markdown-viewer><div class="marked">
    <h4>Excluded features</h4>
    <ul><li>Legacy account pages</li><li>Reports involving <code>fixtures</code> <a href="https://reference.example">reference</a></li></ul>
    <script>ignored script</script>
  </div></lib-markdown-viewer><button>View changes</button></div>
</lib-researcher-program-detail-box>
<lib-researcher-program-detail-box>
  <div class="detail-header">Severity assessment</div>
  <div class="detail-content"><div class="marked">Separate chapter</div></div>
</lib-researcher-program-detail-box>
</body></html>`

type publicPolicyHTTPFunc func(*http.Request) (*http.Response, error)

func (f publicPolicyHTTPFunc) Do(r *http.Request) (*http.Response, error) { return f(r) }

func TestIntigritiPublicPolicyReadsOnlyTheNamedPolicy(t *testing.T) {
	const source = "https://app.intigriti.com/programs/acorn/portal/detail"
	client := publicPolicyHTTPFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != source || r.Method != http.MethodGet ||
			r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Fatalf("unexpected public request: %s %s", r.Method, r.URL)
		}
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": {"text/html; charset=utf-8"}},
			Body:       io.NopCloser(strings.NewReader(publicPolicyFixture)),
		}, nil
	})
	text, err := readIntigritiPublicExclusions(t.Context(), client, source)
	want := "Excluded features\n• Legacy account pages\n• Reports involving fixtures reference (https://reference.example)"
	if err != nil || text != want {
		t.Fatalf("policy = %q, err = %v", text, err)
	}
	if _, err := extractIntigritiPublicExclusions(strings.NewReader("<div>Out of scope</div>")); err == nil {
		t.Fatal("an asset badge alone was mistaken for the full policy")
	}
}
