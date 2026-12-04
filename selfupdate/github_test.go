package selfupdate

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type releaseTransport func(*http.Request) (*http.Response, error)

func (f releaseTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFetchLatestUsesForkRelease(t *testing.T) {
	client := &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		if got := r.URL.String(); got != "https://api.github.com/repos/coldrainh/yuanshi/releases/latest" {
			t.Fatalf("unexpected update source: %s", got)
		}
		if r.Method != http.MethodGet || r.Header.Get("Accept") != "application/vnd.github+json" {
			t.Fatalf("invalid GitHub request: %s %v", r.Method, r.Header)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{
			"tag_name":"v0.3.16",
			"assets":[
				{"name":"yuanshi-0.3.16-linux-arm64.zip","browser_download_url":"https://github.com/coldrainh/yuanshi/releases/download/v0.3.16/yuanshi-0.3.16-linux-arm64.zip"},
				{"name":"SHA256SUMS","browser_download_url":"https://github.com/coldrainh/yuanshi/releases/download/v0.3.16/SHA256SUMS"}
			]
		}`))}, nil
	})}
	rel, err := FetchLatest(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{AssetName(rel.TagName, "linux", "arm64"), sumsAsset} {
		asset, ok := rel.FindAsset(name)
		if !ok {
			t.Fatalf("missing release asset %s", name)
		}
		body, err := get(context.Background(), &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("asset"))}, nil
		})}, asset.URL)
		if err != nil {
			t.Fatalf("fork asset URL rejected: %v", err)
		}
		body.Close()
	}
}

func TestFetchLatestMissingRelease(t *testing.T) {
	client := &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})}
	_, err := FetchLatest(context.Background(), client)
	if err == nil || !strings.Contains(err.Error(), "coldrainh/yuanshi") || !strings.Contains(err.Error(), "不可访问或尚未发布") {
		t.Fatalf("unexpected missing-release error: %v", err)
	}
}

func TestUpdateUserAgent(t *testing.T) {
	for _, tc := range []struct{ env, want string }{
		{"", ""},
		{"Captured-UA/1.0", "Captured-UA/1.0"},
	} {
		t.Run(tc.env, func(t *testing.T) {
			t.Setenv("YUANSHI_HTTP_USER_AGENT", tc.env)
			calls := 0
			client := &http.Client{Transport: releaseTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				if got := req.UserAgent(); tc.want == "" && !strings.HasPrefix(got, "Mozilla/5.0 ") {
					t.Errorf("random UA missing: %q", got)
				} else if tc.want != "" && got != tc.want {
					t.Errorf("User-Agent = %q, want %q", got, tc.want)
				}
				body := `{"tag_name":"v0.3.17"}`
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			if _, err := FetchLatest(context.Background(), client); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"SHA256SUMS", "yuanshi.zip"} {
				body, err := get(context.Background(), client, "https://github.com/coldrainh/yuanshi/releases/download/v0.3.17/"+name)
				if err != nil {
					t.Fatal(err)
				}
				body.Close()
			}
			if calls != 3 {
				t.Fatalf("calls = %d, want 3", calls)
			}
		})
	}
}

// 配了令牌就必须带上 Authorization 头，否则等于没配。
func TestFetchLatestSendsToken(t *testing.T) {
	var got string
	client := &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		got = r.Header.Get("Authorization")
		body := `{"tag_name":"v0.3.32","assets":[]}`
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(body)),
		}, nil
	})}
	if _, err := FetchLatestWithToken(context.Background(), client, "ghp_example"); err != nil {
		t.Fatalf("FetchLatestWithToken: %v", err)
	}
	if got != "Bearer ghp_example" {
		t.Fatalf("Authorization = %q, want %q", got, "Bearer ghp_example")
	}
}

// 匿名时不能带 Authorization（带了反而会被 GitHub 按无效票据拒）。
func TestFetchLatestAnonymousSendsNoToken(t *testing.T) {
	var got string
	client := &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		got = r.Header.Get("Authorization")
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"tag_name":"v0.3.32","assets":[]}`)),
		}, nil
	})}
	if _, err := FetchLatest(context.Background(), client); err != nil {
		t.Fatalf("FetchLatest: %v", err)
	}
	if got != "" {
		t.Fatalf("匿名请求不该带 Authorization，实际 %q", got)
	}
}

// 令牌无效（401）要和"没配令牌"分开说：前者该去改令牌，后者该去补配额。
func TestFetchLatestInvalidTokenMessage(t *testing.T) {
	client := &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})}
	_, err := FetchLatestWithToken(context.Background(), client, "bad")
	if err == nil || !strings.Contains(err.Error(), "令牌") {
		t.Fatalf("401 应提示令牌无效，实际: %v", err)
	}
}

// 限流提示要按"有没有配令牌"给出不同的下一步。
func TestFetchLatestRateLimitMessageMentionsToken(t *testing.T) {
	client := &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})}
	_, err := FetchLatest(context.Background(), client)
	if err == nil || !strings.Contains(err.Error(), "令牌") {
		t.Fatalf("匿名限流应提示可配置令牌，实际: %v", err)
	}
}
