// Package bounty reads program metadata from researcher APIs and public catalogs.
package bounty

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/coldrainh/yuanshi/db"
)

type Client interface {
	TestConnection(context.Context) error
	FetchPrograms(context.Context) (db.BountyBatch, error)
}

type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

type catalogClient struct {
	config db.BountyProvider
	http   HTTPDoer
	base   string
}

var platformBases = map[string]string{
	"intigriti":            "https://api.intigriti.com/external/researcher",
	"hackerone":            "https://api.hackerone.com",
	"bugcrowd":             "https://hacker-api.bugcrowd.com",
	db.BountyProviderChaos: "https://api.github.com/repos/projectdiscovery/public-bugbounty-programs/contents",
}

var catalogHTTPClient = &http.Client{
	Timeout: 25 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func NewClient(config db.BountyProvider, client HTTPDoer, baseURL string) Client {
	if client == nil {
		client = catalogHTTPClient
	}
	if baseURL == "" {
		baseURL = platformBases[config.Provider]
	}
	return &catalogClient{config: config, http: client, base: strings.TrimRight(baseURL, "/")}
}

func (c *catalogClient) TestConnection(ctx context.Context) error {
	switch c.config.Provider {
	case "intigriti":
		_, err := c.intigritiPage(ctx, 1, 0)
		return err
	case "hackerone":
		_, err := readHackerPage[hackerProgram](ctx, c, "/v1/hackers/programs", 1, 1)
		return err
	case "bugcrowd":
		_, err := c.bugcrowdPage(ctx, 1, 0)
		return err
	case db.BountyProviderChaos:
		_, err := c.fetchChaos(ctx)
		return err
	default:
		return &providerError{code: "unknown_provider"}
	}
}

func (c *catalogClient) FetchPrograms(ctx context.Context) (db.BountyBatch, error) {
	switch c.config.Provider {
	case "intigriti":
		return c.fetchIntigriti(ctx)
	case "hackerone":
		return c.fetchHackerOne(ctx)
	case "bugcrowd":
		return c.fetchBugcrowd(ctx)
	case db.BountyProviderChaos:
		return c.fetchChaos(ctx)
	default:
		return db.BountyBatch{}, &providerError{code: "unknown_provider"}
	}
}

type providerError struct {
	status     int
	code       string
	retryAfter time.Duration
}

func (e *providerError) Error() string {
	if message, ok := connectionMessages[e.code]; ok {
		return message
	}
	return "The platform request failed."
}

var connectionMessages = map[string]string{
	"unknown_provider":      "Unknown bounty platform.",
	"network":               "Could not reach the platform API.",
	"bad_response":          "The platform returned an unexpected response.",
	"invalid_token":         "The platform rejected the token. Check or replace the credentials.",
	"token_expired":         "The token expired. Create and save a replacement.",
	"token_revoked":         "The token was revoked. Create and save a replacement.",
	"permission":            "The token does not have permission to read this platform's catalog.",
	"insufficient_scope":    "The Bugcrowd token needs the read:engagement_list scope.",
	"hacker_api_disabled":   "The Bugcrowd Hacker API is not enabled for this account.",
	"identity_not_verified": "The Bugcrowd account must complete identity verification.",
	"user_banned":           "This account is not permitted to use the Bugcrowd Hacker API.",
	"program_unavailable":   "The program is no longer available from this source.",
	"scope_not_published":   "The platform has not published this program's scope.",
	"scope_unavailable":     "The platform has not provided the complete scope.",
	"rate_limited":          "The platform rate limit was reached. Retry later.",
	"service_error":         "The platform API returned an error.",
}

func ConnectionResult(err error) db.BountyConnection {
	if err == nil {
		return db.BountyConnection{State: "connected"}
	}
	var remote *providerError
	if !errors.As(err, &remote) {
		remote = &providerError{code: "network"}
	}
	state := "error"
	if remote.status == http.StatusForbidden {
		state = "permission"
	}
	return db.BountyConnection{State: state, Code: remote.code, Message: remote.Error()}
}

func catalogIssue(id string, err error) db.BountySyncIssue {
	result := ConnectionResult(err)
	state := "error"
	if result.Code == "program_unavailable" {
		state = "unavailable"
	}
	return db.BountySyncIssue{ExternalID: id, State: state, Code: result.Code}
}

func bountyIssue(id string, confirmed *bool) db.BountySyncIssue {
	if confirmed != nil && !*confirmed {
		return db.BountySyncIssue{ExternalID: id, State: "unavailable", Code: "no_bounty"}
	}
	return db.BountySyncIssue{ExternalID: id, State: "error", Code: "bounty_unknown"}
}

func httpError(provider string, status int, payload []byte) *providerError {
	if provider == db.BountyProviderChaos {
		switch status {
		case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
			return &providerError{code: "service_error"}
		}
	}
	var envelope struct {
		Code   string `json:"code"`
		Errors []struct {
			Code string `json:"code"`
		} `json:"errors"`
	}
	_ = json.Unmarshal(payload, &envelope)
	if envelope.Code == "" && len(envelope.Errors) > 0 {
		envelope.Code = envelope.Errors[0].Code
	}
	code := "service_error"
	switch status {
	case http.StatusUnauthorized:
		code = "invalid_token"
		if envelope.Code == "token_expired" || envelope.Code == "token_revoked" {
			code = envelope.Code
		}
	case http.StatusForbidden:
		code = "permission"
		if provider == "bugcrowd" {
			switch envelope.Code {
			case "insufficient_scope", "hacker_api_disabled", "identity_not_verified", "user_banned":
				code = envelope.Code
			default:
				if strings.Contains(string(payload), "read:engagement_list") {
					code = "insufficient_scope"
				}
			}
		}
	case http.StatusNotFound:
		code = "program_unavailable"
		if envelope.Code == "scope_not_published" {
			code = envelope.Code
		}
	case http.StatusTooManyRequests:
		code = "rate_limited"
	}
	return &providerError{status: status, code: code}
}

func (c *catalogClient) read(ctx context.Context, path string, out any) error {
	err := c.readOnce(ctx, path, out)
	var failure *providerError
	if !errors.As(err, &failure) || ctx.Err() != nil {
		return err
	}
	delay := failure.retryAfter
	if failure.code == "network" {
		delay = 300 * time.Millisecond
	}
	if delay <= 0 {
		return err
	}
	// Both requests are reads. One retry covers an interrupted connection or rate limit.
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return c.readOnce(ctx, path, out)
	}
}

func (c *catalogClient) readOnce(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return &providerError{code: "bad_response"}
	}
	req.Header.Set("Accept", "application/json")
	switch c.config.Provider {
	case "intigriti":
		req.Header.Set("Authorization", "Bearer "+c.config.TokenSecret)
	case "hackerone":
		req.SetBasicAuth(c.config.TokenID, c.config.TokenSecret)
	case "bugcrowd":
		req.Header.Set("Authorization", "Token "+c.config.TokenID+":"+c.config.TokenSecret)
	case db.BountyProviderChaos:
		req.Header.Set("Accept", "application/vnd.github.raw+json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return &providerError{code: "network"}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		payload, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		failure := httpError(c.config.Provider, resp.StatusCode, payload)
		// GitHub can signal a rate limit with 403 as well as 429.
		if c.config.Provider == db.BountyProviderChaos && resp.StatusCode == http.StatusForbidden &&
			(resp.Header.Get("X-RateLimit-Remaining") == "0" || resp.Header.Get("Retry-After") != "") {
			failure.code = "rate_limited"
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			seconds, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
			if seconds > 0 && seconds <= 60 {
				failure.retryAfter = time.Duration(seconds) * time.Second
			}
		}
		return failure
	}
	const responseLimit = 32 * 1024 * 1024
	payload, err := io.ReadAll(io.LimitReader(resp.Body, responseLimit+1))
	if err != nil {
		return &providerError{code: "network"}
	}
	if len(payload) > responseLimit || json.Unmarshal(payload, out) != nil {
		return &providerError{code: "bad_response"}
	}
	return nil
}

func validSegment(value string) bool {
	return value != "" && value != "." && value != ".." && !strings.ContainsAny(value, "/\\?#")
}

func httpsLink(link string) string {
	parsed, err := url.Parse(link)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return ""
	}
	return link
}

func suppliedTime(value string) *time.Time {
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return nil
	}
	return &t
}

func laterTime(a, b *time.Time) *time.Time {
	if a != nil && (b == nil || a.After(*b)) {
		return a
	}
	return b
}
