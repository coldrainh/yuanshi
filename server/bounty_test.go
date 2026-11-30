package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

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
		{http.MethodPost, "/api/bounty/programs/1/launch-task"},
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
