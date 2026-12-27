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

func (s *githubAuthorizationStore) consume(state, browser string, confirmation bool) (githubAuthorization, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	flow, ok := s.pending[state]
	if !ok || !time.Now().Before(flow.expiresAt) || (flow.login != "") != confirmation ||
		subtle.ConstantTimeCompare([]byte(flow.browser), []byte(browser)) != 1 {
		return githubAuthorization{}, false
	}
	delete(s.pending, state)
	return flow, true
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
		s.sendOAuthError(c, errorx.ErrInvalidRequest)
		return
	}
	gh := s.auth.GetGitHubOAuth()
	if gh == nil {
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
		s.sendOAuthError(c, errorx.ErrInvalidRequest)
		return
	}
	if params.Get("code_challenge") != "" && params.Get("code_challenge_method") == "" {
		params.Set("code_challenge_method", "plain")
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
	if gh == nil || code == "" || err != nil {
		s.sendOAuthError(c, errorx.ErrInvalidRequest)
		return
	}
	flow, ok := s.githubAuthorizations.consume(state, browser, false)
	if !ok {
		s.sendOAuthError(c, errorx.ErrInvalidRequest)
		return
	}
	setGitHubBrowserCookie(c, state, "", -1)

	ctx := c.Request.Context()
	token, err := gh.ExchangeCode(ctx, code)
	if err != nil || token == nil || token.AccessToken == "" {
		s.sendOAuthError(c, errorx.ErrInvalidGrant)
		return
	}
	user, err := gh.GetUserInfo(ctx, token.AccessToken)
	if err != nil || user == nil || user.Username == "" {
		s.sendOAuthError(c, errorx.ErrInvalidRequest)
		return
	}
	allowed := slices.ContainsFunc(s.auth.GetGitHubAllowedLogins(), func(login string) bool {
		return strings.EqualFold(login, user.Username)
	})
	if !allowed {
		c.String(http.StatusForbidden, "This GitHub account is not allowed to authorize this gateway.")
		return
	}

	flow.login = user.Username
	flow.browser = rand.Text()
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
		s.sendOAuthError(c, errorx.ErrInvalidRequest)
		return
	}
	state := c.Request.PostForm.Get("state")
	browser, err := c.Cookie(githubBrowserCookiePrefix + state)
	if err != nil {
		s.sendOAuthError(c, errorx.ErrInvalidRequest)
		return
	}
	flow, ok := s.githubAuthorizations.consume(state, browser, true)
	if !ok {
		s.sendOAuthError(c, errorx.ErrInvalidRequest)
		return
	}
	setGitHubBrowserCookie(c, state, "", -1)

	redirect, err := url.Parse(flow.params.Get("redirect_uri"))
	if err != nil {
		s.sendOAuthError(c, errorx.ErrInvalidRedirectURI)
		return
	}
	request := c.Request.Clone(c.Request.Context())
	request.URL = &url.URL{Path: "/authorize", RawQuery: flow.params.Encode()}
	resp, err := s.auth.Authorize(request.Context(), request)
	if err != nil {
		s.sendOAuthError(c, err)
		return
	}
	if resp == nil || resp.Code == "" {
		s.sendOAuthError(c, errorx.ErrInvalidGrant)
		return
	}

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
