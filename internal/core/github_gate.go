package core

import (
	"crypto/rand"
	"crypto/subtle"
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
	githubBrowserCookiePrefix = "unla_github_authorization_"
	githubConfirmPath         = "/authorize/github/confirm"
	githubFlowTTL             = 10 * time.Minute
	maxGitHubFlows            = 1024
)

type githubAuthorization struct {
	params    url.Values
	browser   string
	login     string
	expiresAt time.Time
}

type githubAuthorizationStore struct {
	mu      sync.Mutex
	pending map[string]githubAuthorization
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

	state := rand.Text()
	flow.expiresAt = now.Add(githubFlowTTL)
	s.pending[state] = flow
	return state
}

func (s *githubAuthorizationStore) inspect(state, browser string, confirmation bool) (githubAuthorization, error) {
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
	if subtle.ConstantTimeCompare([]byte(flow.browser), []byte(browser)) != 1 {
		return githubAuthorization{}, errorx.ErrBrowserCookieMismatch
	}
	return flow, nil
}

func (s *githubAuthorizationStore) consume(state, browser string, confirmation bool) (githubAuthorization, bool) {
	flow, err := s.inspect(state, browser, confirmation)
	if err != nil {
		return githubAuthorization{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Re-check under the write lock before deleting, preventing a concurrent
	// submission from consuming a flow twice.
	current, ok := s.pending[state]
	if !ok || current.browser != flow.browser || current.login != flow.login {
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

func setGitHubBrowserCookie(c *gin.Context, state, browser string, maxAge int) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     githubBrowserCookiePrefix + state,
		Value:    browser,
		Path:     "/authorize/github",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   c.Request.TLS != nil || c.GetHeader("X-Forwarded-Proto") == "https",
		SameSite: http.SameSiteLaxMode,
	})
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
	for _, key := range []string{"client_id", "redirect_uri", "response_type", "scope", "state", "code_challenge", "code_challenge_method"} {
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

	// Use a separate browser secret for each authorization attempt.
	browser := rand.Text()
	state := s.githubAuthorizations.issue(githubAuthorization{params: params, browser: browser})
	if state == "" {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "temporarily_unavailable"})
		return
	}
	setGitHubBrowserCookie(c, state, browser, int(githubFlowTTL.Seconds()))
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
	browser, err := c.Cookie(githubBrowserCookiePrefix + state)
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
	if err != nil {
		s.logGitHubApprovalFailure("browser_cookie_missing")
		s.sendOAuthError(c, errorx.ErrBrowserCookieMissing)
		return
	}
	flow, err := s.githubAuthorizations.inspect(state, browser, false)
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
	flow.browser = rand.Text()
	// The GitHub callback has passed identity checks. Consume the initial
	// browser flow only now; failures before this point remain retryable.
	if _, err := s.githubAuthorizations.consume(state, browser, false); err == false {
		s.logGitHubApprovalFailure("authorization_flow_consume_failed")
		s.sendOAuthError(c, errorx.ErrAuthorizationFlowExpired)
		return
	}
	setGitHubBrowserCookie(c, state, "", -1)
	confirmation := s.githubAuthorizations.issue(flow)
	if confirmation == "" {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "temporarily_unavailable"})
		return
	}
	setGitHubBrowserCookie(c, confirmation, flow.browser, int(githubFlowTTL.Seconds()))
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
	browser, err := c.Cookie(githubBrowserCookiePrefix + state)
	if err != nil {
		s.logGitHubApprovalFailure("browser_cookie_missing")
		s.sendOAuthError(c, errorx.ErrBrowserCookieMissing)
		return
	}

	// Inspect but do not consume yet. If Authorize fails (for example, a
	// missing/invalid PKCE parameter), the approval page can be retried and
	// the server does not force the user through GitHub again.
	s.githubConfirmMu.Lock()
	defer s.githubConfirmMu.Unlock()
	flow, err := s.githubAuthorizations.inspect(state, browser, true)
	if err != nil {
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
	if _, ok := s.githubAuthorizations.consume(state, browser, true); !ok {
		s.logGitHubApprovalFailure("authorization_flow_consume_failed")
		s.sendOAuthError(c, errorx.ErrAuthorizationFlowExpired)
		return
	}
	setGitHubBrowserCookie(c, state, "", -1)

	q := redirect.Query()
	q.Set("code", resp.Code)
	if resp.State != "" {
		q.Set("state", resp.State)
	}
	redirect.RawQuery = q.Encode()
	c.Header("Cache-Control", "no-store")
	c.Header("Referrer-Policy", "no-referrer")
	c.Redirect(http.StatusSeeOther, redirect.String())
}
