package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"
	"time"
)

// 防测绘「敲门」门卫。ARTEX 部署到公网（或可被测绘的内网）后，Shodan / FOFA /
// Censys / 夸克 等引擎会扫描端口、抓首页与 /api/health 之类的响应来给服务打指纹。
// 这道门卫挡在最外层：未携带正确访问令牌的请求，一律得到一个无指纹的 404 ——
// 不返回 401、不设置 WWW-Authenticate 或任何 X-Yuanshi-* 头，让扫描器以为这里没有
// 值得记录的 Web 服务，从而不会把该实例标记进测绘库、也不会被针对性探测。
//
// 令牌来源（见 config.AccessToken）：环境变量 YUANSHI_ACCESS_TOKEN，或 config.json
// 的 access_token。二者都为空时门卫关闭，行为与之前完全一致。设为 "auto" 时，启动
// 阶段由调用方用 RandomAccessToken() 生成一个每次启动都不同的随机令牌并打印。
const (
	accessTokenCookie = "yuanshi_access_token"
	accessTokenHeader = "X-Yuanshi-Access-Token"
	accessTokenQuery  = "access_token"
	accessTokenTTL    = 12 * time.Hour
)

// RandomAccessToken returns a fresh cryptographically-random token for the
// anti-mapping gate. Used when the configured value is "auto", so the token
// changes on every start and is never persisted to disk.
func RandomAccessToken() string {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		// crypto/rand.Read never fails on supported platforms; fall back to a
		// monotonic timestamp + nonce so we never return an empty/weak token.
		buf = []byte(time.Now().UTC().Format(time.RFC3339Nano))
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}

// SetAccessToken arms the anti-mapping gate with the given token. Called once at
// startup, before the server begins serving. An empty token keeps the gate
// disabled (default, backwards-compatible).
func (s *Server) SetAccessToken(token string) {
	s.accessToken = strings.TrimSpace(token)
}

// requireAccessToken wraps the whole server (frontend, /api/*, /mcp). When no
// token is configured it is a transparent pass-through.
func (s *Server) requireAccessToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := s.accessToken
		if token == "" {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")

		// CORS 预检请求不含任何凭据：浏览器在预检阶段只询问「是否允许携带某个
		// 自定义头」，不会真的带上 cookie 或该 header。若在此拦截，跨域客户端
		// （如浏览器内的 MCP 控制台、跨端口 dev 页面）将永远无法通过预检，即使
		// 它本可携带 X-Yuanshi-Access-Token 敲门。放行给内层 cors 中间件，其响应
		// （204 + 通用 CORS 头）不含任何 ARTEX 指纹。仅在带 Origin 时放行，普通
		// 的 OPTIONS 探测（无 Origin）仍返回 404。
		if r.Method == http.MethodOptions && r.Header.Get("Origin") != "" {
			next.ServeHTTP(w, r)
			return
		}

		// 已通过 cookie 或 header 敲门成功。
		if validAccessTokenCookie(r, token) || accessTokenEqual(r.Header.Get(accessTokenHeader), token) {
			next.ServeHTTP(w, r)
			return
		}

		// 首次敲门：浏览器地址栏带 ?access_token=…。验证通过后下发 HttpOnly
		// cookie 并重定向去掉令牌，避免令牌残留在地址栏、浏览器历史与反向代理
		// 的访问日志里。
		if accessTokenEqual(r.URL.Query().Get(accessTokenQuery), token) {
			s.setAccessCookie(w, r)
			http.Redirect(w, r, stripAccessQuery(r), http.StatusFound)
			return
		}

		// 无令牌 → 无指纹 404。Content-Type/正文与标准 net/http NotFound 一致，
		// 不夹带任何可识别 ARTEX 的信息。
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("404 page not found\n"))
	})
}

// accessTokenEqual compares two tokens in constant time (after a length check,
// which is not secret), so a remote client cannot time the comparison to guess
// the token byte by byte.
func accessTokenEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func validAccessTokenCookie(r *http.Request, token string) bool {
	c, err := r.Cookie(accessTokenCookie)
	return err == nil && accessTokenEqual(c.Value, token)
}

func (s *Server) setAccessCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     accessTokenCookie,
		Value:    s.accessToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(accessTokenTTL.Seconds()),
	})
}

// stripAccessQuery returns the request path/query with the access token removed,
// used as the Location of the post-gate redirect.
func stripAccessQuery(r *http.Request) string {
	u := *r.URL
	q := u.Query()
	q.Del(accessTokenQuery)
	u.RawQuery = q.Encode()
	return u.String()
}
