package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAccessTokenGateDisabledPassthrough(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})
	s := &Server{} // no token configured
	h := s.requireAccessToken(next)

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusTeapot {
		t.Fatalf("disabled gate should pass through, got %d", w.Code)
	}
}

func TestAccessTokenGateRejectsWithoutToken(t *testing.T) {
	s := &Server{accessToken: "s3cret-token"}
	h := s.requireAccessToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for _, path := range []string{"/", "/api/health", "/mcp", "/login", "/function/bounty"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s: want 404, got %d", path, w.Code)
		}
		if body := w.Body.String(); body != "404 page not found\n" {
			t.Fatalf("%s: unexpected body %q", path, body)
		}
		// 无指纹：不得出现 WWW-Authenticate、X-Yuanshi-* 等任何暴露身份的头。
		if hdr := w.Header().Get("WWW-Authenticate"); hdr != "" {
			t.Fatalf("%s: leaked WWW-Authenticate %q", path, hdr)
		}
		for k := range w.Header() {
			if strings.HasPrefix(strings.ToLower(k), "x-yuanshi-") {
				t.Fatalf("%s: leaked fingerprint header %q", path, k)
			}
		}
	}
}

func TestAccessTokenGateAcceptsHeaderAndCookie(t *testing.T) {
	s := &Server{accessToken: "s3cret-token"}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := s.requireAccessToken(next)

	// header
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	r.Header.Set(accessTokenHeader, "s3cret-token")
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("header token: got %d", w.Code)
	}

	// cookie
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: accessTokenCookie, Value: "s3cret-token"})
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("cookie token: got %d", w.Code)
	}

	// wrong token
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set(accessTokenHeader, "wrong")
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("wrong token: got %d", w.Code)
	}
}

func TestAccessTokenGateQueryRedirectAndCookie(t *testing.T) {
	s := &Server{accessToken: "s3cret-token"}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := s.requireAccessToken(next)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/login?access_token=s3cret-token&next=/home", nil)
	h.ServeHTTP(w, r)

	if w.Code != http.StatusFound {
		t.Fatalf("query gate should redirect, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/login?next=%2Fhome" {
		t.Fatalf("Location should strip token, got %q", loc)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != accessTokenCookie || cookies[0].Value != "s3cret-token" {
		t.Fatalf("expected access cookie, got %+v", cookies)
	}
	if !cookies[0].HttpOnly {
		t.Fatal("access cookie must be HttpOnly")
	}

	// 带错 token 的 query 不重定向、不下发 cookie，而是 404。
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/?access_token=wrong", nil)
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("wrong query token: got %d", w.Code)
	}
	if len(w.Result().Cookies()) != 0 {
		t.Fatal("wrong token must not set a cookie")
	}
}

func TestAccessTokenGateAllowsCorsPreflight(t *testing.T) {
	s := &Server{accessToken: "s3cret-token"}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	h := s.requireAccessToken(next)

	// 带 Origin 的 OPTIONS 预检必须放行，让内层 cors 中间件处理。
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodOptions, "/api/health", nil)
	r.Header.Set("Origin", "http://localhost:3000")
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("preflight should pass through, got %d", w.Code)
	}

	// 无 Origin 的 OPTIONS 探测仍应 404，避免绕过门卫。
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodOptions, "/api/health", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("probe OPTIONS should be rejected, got %d", w.Code)
	}
}

func TestRandomAccessToken(t *testing.T) {
	a := RandomAccessToken()
	b := RandomAccessToken()
	if a == "" || b == "" {
		t.Fatal("token must not be empty")
	}
	if a == b {
		t.Fatal("two consecutive tokens must differ")
	}
	// 32 random bytes → base64.RawURLEncoding = 43 chars, URL-safe alphabet.
	if len(a) != 43 || len(b) != 43 {
		t.Fatalf("unexpected token length: %d, %d", len(a), len(b))
	}
	for _, tok := range []string{a, b} {
		for _, ch := range tok {
			if !(ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_') {
				t.Fatalf("non-url-safe character %q in token", ch)
			}
		}
	}
}

func TestAccessTokenGateProtectsWholeHandler(t *testing.T) {
	s := &Server{jwtKey: []byte("gate-http-test-signing-key-32ch"), accessToken: "top-secret"}
	h := s.Handler()

	// 未敲门：即使 /api/health 这种无需 JWT 的端点也必须 404。
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("ungated /api/health: got %d", w.Code)
	}

	// 带正确令牌：health 正常返回 200。
	w = httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	r.Header.Set(accessTokenHeader, "top-secret")
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("gated /api/health: got %d", w.Code)
	}
}
