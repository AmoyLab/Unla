package core

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/amoylab/unla/internal/common/errorx"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

const (
	githubConfirmPath = "/authorize/github/confirm"
	githubFlowTTL     = 10 * time.Minute
	maxGitHubFlows    = 1024
)

type githubAuthorization struct {
	params    url.Values
	login     string
	expiresAt time.Time
}

type githubApprovalResult struct {
	location  string
	expiresAt time.Time
}

type githubAuthorizationStore struct {
	mu        sync.Mutex
	pending   map[string]githubAuthorization
	completed map[string]githubApprovalResult
}

func (s *githubAuthorizationStore) issue(flow githubAuthorization) string {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	for state, entry := range s.pending {
		if !now.Before(entry.expiresAt) {
			delete(s.pending, state)
		}
	}
	if len(s.pending) >= maxGitHubFlows {
		return ""
	}
	if s.pending == nil {
		s.pending = make(map[string]githubAuthorization)
	}
	if s.completed == nil {
		s.completed = make(map[string]githubApprovalResult)
	}
	for state, result := range s.completed {
		if !now.Before(result.expiresAt) {
			delete(s.completed, state)
		}
	}

	state := rand.Text()
	flow.expiresAt = now.Add(githubFlowTTL)
	s.pending[state] = flow
	return state
}

func (s *githubAuthorizationStore) inspect(state string, confirmation bool) (githubAuthorization, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	flow, ok := s.pending[state]
	if !ok {
		return githubAuthorization{}, errorx.ErrAuthorizationFlowExpired
	}
	if !time.Now().Before(flow.expiresAt) {
		delete(s.pending, state)
		return githubAuthorization{}, errorx.ErrAuthorizationFlowExpired
	}
	if (flow.login != "") != confirmation {
		return githubAuthorization{}, errorx.ErrAuthorizationFlowExpired
	}
	return flow, nil
}

func (s *githubAuthorizationStore) completedResult(state string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	result, ok := s.completed[state]
	if !ok || !time.Now().Before(result.expiresAt) {
		if ok {
			delete(s.completed, state)
		}
		return "", false
	}
	return result.location, true
}

func (s *githubAuthorizationStore) markCompleted(state, location string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.completed == nil {
		s.completed = make(map[string]githubApprovalResult)
	}
	s.completed[state] = githubApprovalResult{location: location, expiresAt: time.Now().Add(time.Minute)}
}

func (s *githubAuthorizationStore) consume(state string, confirmation bool) (githubAuthorization, bool) {
	flow, err := s.inspect(state, confirmation)
	if err != nil {
		return githubAuthorization{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Re-check under the write lock before deleting, preventing a concurrent
	// submission from consuming a flow twice.
	current, ok := s.pending[state]
	if !ok || current.login != flow.login {
		return githubAuthorization{}, false
	}
	delete(s.pending, state)
	return flow, true
}

func (s *Server) logGitHubApprovalFailure(reason string) {
	if s.logger != nil {
		s.logger.Warn("github gateway authorization failed", zap.String("reason", reason))
	}
}

// renderGitHubRedirectPage returns a browser-compatible redirect page instead
// of relying on a 303/302 response after a form POST. Embedded webviews differ
// in how they handle cross-site redirects after POST, while this page gives
// them three equivalent ways to continue: meta refresh, JavaScript location,
// and an explicit link.
func renderGitHubRedirectPage(c *gin.Context, location string) {
	escaped := html.EscapeString(location)
	jsonLocation, _ := json.Marshal(location)
	c.Header("Cache-Control", "no-store")
	c.Header("Referrer-Policy", "no-referrer")
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(fmt.Sprintf(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Continuing authorization</title><meta http-equiv="refresh" content="0;url=%s">
<script>window.location.replace(%s);</script></head>
<body><p>Continuing authorization…</p><p><a href="%s">Continue</a></p></body></html>`, escaped, jsonLocation, escaped)))
}

func (s *Server) startGitHubAuthorization(c *gin.Context) {
	if c.Request.Method != http.MethodGet || len(c.Request.URL.RawQuery) > 8<<10 {
		s.logGitHubApprovalFailure("invalid_request")
		s.sendOAuthError(c, errorx.ErrInvalidRequest)
		return
	}
	gh := s.auth.GetGitHubOAuth()
	if gh == nil {
		s.logGitHubApprovalFailure("github_provider_unavailable")
		s.sendOAuthError(c, errorx.ErrInvalidRequest)
		return
	}

	params := make(url.Values)
	for _, key := range []string{"client_id", "redirect_uri", "response_type", "scope", "resource", "state", "code_challenge", "code_challenge_method"} {
		if v := c.Query(key); v != "" {
			params.Set(key, v)
		}
	}
	if params.Get("client_id") == "" || params.Get("redirect_uri") == "" || params.Get("response_type") == "" {
		s.logGitHubApprovalFailure("missing_authorization_parameter")
		s.sendOAuthError(c, errorx.ErrMissingAuthorizationParameter)
		return
	}
	// Validate public-client PKCE before redirecting to GitHub. This avoids a
	// full GitHub login + approval page round trip for a request that cannot
	// ever produce an authorization code.
	public, err := s.auth.IsPublicClient(c.Request.Context(), params.Get("client_id"))
	if err != nil {
		s.logGitHubApprovalFailure("invalid_client")
		s.sendOAuthError(c, err)
		return
	}
	if public && params.Get("code_challenge") == "" {
		s.logGitHubApprovalFailure("missing_code_challenge")
		s.sendOAuthError(c, errorx.ErrMissingCodeChallenge)
		return
	}
	if params.Get("code_challenge") != "" && params.Get("code_challenge_method") != "S256" {
		s.logGitHubApprovalFailure("unsupported_code_challenge_method")
		s.sendOAuthError(c, errorx.ErrUnsupportedCodeChallengeMethod)
		return
	}

	// state itself is the authorization-flow credential. It is generated with
	// cryptographically secure randomness and is carried through GitHub and the
	// approval form, so no browser cookie binding is needed for embedded clients.
	state := s.githubAuthorizations.issue(githubAuthorization{params: params})
	if state == "" {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "temporarily_unavailable"})
		return
	}
	c.Header("Cache-Control", "no-store")
	c.Redirect(http.StatusFound, gh.GetAuthURL(state))
}

func (s *Server) handleGitHubAuthorizeCallback(c *gin.Context) {
	if !s.auth.IsGitHubGateActive() {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	gh := s.auth.GetGitHubOAuth()
	code := c.Query("code")
	state := c.Query("state")
	if gh == nil {
		s.logGitHubApprovalFailure("github_provider_unavailable")
		s.sendOAuthError(c, errorx.ErrInvalidRequest)
		return
	}
	if code == "" {
		s.logGitHubApprovalFailure("missing_github_code")
		s.sendOAuthError(c, errorx.ErrInvalidRequest)
		return
	}
	flow, err := s.githubAuthorizations.inspect(state, false)
	if err != nil {
		s.logGitHubApprovalFailure(errorx.ConvertToOAuth2Error(err).ErrorCode)
		s.sendOAuthError(c, err)
		return
	}

	ctx := c.Request.Context()
	token, err := gh.ExchangeCode(ctx, code)
	if err != nil || token == nil || token.AccessToken == "" {
		s.logGitHubApprovalFailure("github_exchange_failed")
		s.sendOAuthError(c, errorx.ErrGitHubExchangeFailed)
		return
	}
	user, err := gh.GetUserInfo(ctx, token.AccessToken)
	if err != nil || user == nil || user.Username == "" {
		s.logGitHubApprovalFailure("github_userinfo_failed")
		s.sendOAuthError(c, errorx.ErrGitHubUserInfoFailed)
		return
	}
	allowed := slices.ContainsFunc(s.auth.GetGitHubAllowedLogins(), func(login string) bool {
		return strings.EqualFold(login, user.Username)
	})
	if !allowed {
		s.logGitHubApprovalFailure("github_login_not_allowed")
		s.sendOAuthError(c, errorx.ErrGitHubLoginNotAllowed)
		return
	}

	flow.login = user.Username
	// The GitHub callback has passed identity checks. Consume the initial
	// state only now; failures before this point remain retryable.
	if _, ok := s.githubAuthorizations.consume(state, false); !ok {
		s.logGitHubApprovalFailure("authorization_flow_consume_failed")
		s.sendOAuthError(c, errorx.ErrAuthorizationFlowExpired)
		return
	}
	confirmation := s.githubAuthorizations.issue(flow)
	if confirmation == "" {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "temporarily_unavailable"})
		return
	}
	c.Header("Cache-Control", "no-store")
	c.Header("Referrer-Policy", "no-referrer")
	c.Header("Content-Security-Policy", "frame-ancestors 'none'; form-action 'self'")
	c.HTML(http.StatusOK, "authorize.html", gin.H{
		"clientName":  flow.params.Get("client_id"),
		"redirectURI": flow.params.Get("redirect_uri"),
		"state":       confirmation,
		"githubLogin": flow.login,
	})
}

func (s *Server) handleGitHubAuthorizeConfirm(c *gin.Context) {
	if !s.auth.IsGitHubGateActive() {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4<<10)
	if err := c.Request.ParseForm(); err != nil {
		s.logGitHubApprovalFailure("invalid_confirm_form")
		s.sendOAuthError(c, errorx.ErrInvalidRequest)
		return
	}
	state := c.Request.PostForm.Get("state")
	if state == "" {
		s.logGitHubApprovalFailure("missing_confirmation_state")
		s.sendOAuthError(c, errorx.ErrAuthorizationFlowExpired)
		return
	}
	// Inspect but do not consume yet. If Authorize fails (for example, a
	// missing/invalid PKCE parameter), the approval page can be retried and
	// the server does not force the user through GitHub again.
	s.githubConfirmMu.Lock()
	defer s.githubConfirmMu.Unlock()
	flow, err := s.githubAuthorizations.inspect(state, true)
	if err != nil {
		// Some embedded webviews submit the approval form twice: once for the
		// navigation and once for their OAuth bridge. A just-completed state is
		// safe to replay as the same redirect for a short grace window; the
		// authorization code itself remains single-use at /token.
		if location, ok := s.githubAuthorizations.completedResult(state); ok {
			renderGitHubRedirectPage(c, location)
			return
		}
		s.logGitHubApprovalFailure(errorx.ConvertToOAuth2Error(err).ErrorCode)
		s.sendOAuthError(c, err)
		return
	}

	redirect, err := url.Parse(flow.params.Get("redirect_uri"))
	if err != nil {
		s.logGitHubApprovalFailure("invalid_redirect_uri")
		s.sendOAuthError(c, errorx.ErrInvalidRedirectURI)
		return
	}
	request := c.Request.Clone(c.Request.Context())
	request.URL = &url.URL{Path: "/authorize", RawQuery: flow.params.Encode()}
	resp, err := s.auth.Authorize(request.Context(), request)
	if err != nil {
		converted := errorx.ConvertToOAuth2Error(err)
		s.logGitHubApprovalFailure(converted.ErrorCode)
		s.sendOAuthError(c, err)
		return
	}
	if resp == nil || resp.Code == "" {
		s.logGitHubApprovalFailure("authorization_code_missing")
		s.sendOAuthError(c, errorx.ErrInvalidGrant)
		return
	}

	// Consume only after all validation and code issuance succeeds. This is
	// the single point that makes a successful approval non-replayable.
	if _, ok := s.githubAuthorizations.consume(state, true); !ok {
		s.logGitHubApprovalFailure("authorization_flow_consume_failed")
		s.sendOAuthError(c, errorx.ErrAuthorizationFlowExpired)
		return
	}
	q := redirect.Query()
	q.Set("code", resp.Code)
	if resp.State != "" {
		q.Set("state", resp.State)
	}
	redirect.RawQuery = q.Encode()
	location := redirect.String()
	// Keep only the completed redirect for a very short idempotency grace
	// window. This handles duplicate form submissions from embedded webviews
	// without retaining or reusing the authorization code at the token endpoint.
	s.githubAuthorizations.markCompleted(state, location)
	renderGitHubRedirectPage(c, location)
}
