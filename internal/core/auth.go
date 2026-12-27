package core

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/amoylab/unla/internal/common/errorx"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// requestBaseURL derives the externally visible base URL from the request,
// honoring the X-Forwarded-Proto header set by reverse proxies/tunnels.
func requestBaseURL(r *http.Request) string {
	scheme := r.Header.Get("X-Forwarded-Proto")
	if scheme == "" {
		scheme = "http"
	}
	return fmt.Sprintf("%s://%s", scheme, r.Host)
}

// bearerChallenge builds the RFC 6750 WWW-Authenticate challenge for a
// protected MCP endpoint, pointing clients at the RFC 9728 metadata URL
// so they can discover authorization_servers without hardcoding paths.
func bearerChallenge(metadataURL string) string {
	return fmt.Sprintf(`Bearer realm="OAuth", resource_metadata="%s", error="invalid_token", error_description="Missing or invalid access token"`, metadataURL)
}

// handleOAuthServerMetadata handles the OAuth server metadata endpoint
func (s *Server) handleOAuthServerMetadata(c *gin.Context) {
	metadata := s.auth.ServerMetadata(c.Request)
	c.JSON(http.StatusOK, metadata)
}

// handleOAuthProtectedResourceMetadata implements RFC 9728 protected
// resource metadata discovery. It serves both the bare form
// (/​.well-known/oauth-protected-resource, resource = gateway root) and
// the path-suffix form (/​.well-known/oauth-protected-resource/<mcp-path>,
// resource = the addressed MCP endpoint).
func (s *Server) handleOAuthProtectedResourceMetadata(c *gin.Context) {
	baseURL := requestBaseURL(c.Request)
	resource := baseURL
	if rest := c.Param("rest"); rest != "" && rest != "/" {
		resource = baseURL + strings.TrimSuffix(rest, "/")
	}
	metadata := map[string]interface{}{
		"resource":                resource,
		"authorization_servers":   []string{baseURL},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":        []string{"openid", "profile", "email"},
	}
	c.JSON(http.StatusOK, metadata)
}

// renderAuthorizationPage renders the OAuth authorization page
func (s *Server) renderAuthorizationPage(c *gin.Context, clientName string, redirectURI string, state string) {
	c.HTML(http.StatusOK, "authorize.html", gin.H{
		"clientName":  clientName,
		"redirectURI": redirectURI,
		"state":       state,
	})
}

// githubAuthorizeParams captures the original MCP client authorize query so it
// can survive the round trip through the external GitHub login (carried in the
// OAuth state parameter).
type githubAuthorizeParams struct {
	ClientID            string `json:"client_id"`
	RedirectURI         string `json:"redirect_uri"`
	ResponseType        string `json:"response_type"`
	Scope               string `json:"scope,omitempty"`
	ClientState         string `json:"client_state,omitempty"`
	CodeChallenge       string `json:"code_challenge,omitempty"`
	CodeChallengeMethod string `json:"code_challenge_method,omitempty"`
}

func encodeGitHubState(p githubAuthorizeParams) string {
	raw, _ := json.Marshal(p)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeGitHubState(state string) (*githubAuthorizeParams, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(state)
	if err != nil {
		return nil, false
	}
	var p githubAuthorizeParams
	if json.Unmarshal(raw, &p) != nil {
		return nil, false
	}
	if p.ClientID == "" || p.RedirectURI == "" || p.ResponseType == "" {
		return nil, false
	}
	return &p, true
}

// handleOAuthAuthorize handles the OAuth authorization endpoint
func (s *Server) handleOAuthAuthorize(c *gin.Context) {
	// GitHub approval gate: authorizations can only be completed by an
	// approved GitHub account, so redirect every request into the GitHub
	// login flow (the plain approval page is disabled in this mode).
	if s.auth.IsGitHubGateActive() {
		if c.Request.Method == http.MethodPost {
			// The approval page is disabled; only the GitHub callback can
			// mint authorization codes in this mode.
			s.logger.Warn("direct POST /authorize rejected by github gate",
				zap.String("remote_addr", c.Request.RemoteAddr))
			s.sendOAuthError(c, errorx.ErrInvalidRequest)
			return
		}
		p := githubAuthorizeParams{
			ClientID:            c.Query("client_id"),
			RedirectURI:         c.Query("redirect_uri"),
			ResponseType:        c.Query("response_type"),
			Scope:               c.Query("scope"),
			ClientState:         c.Query("state"),
			CodeChallenge:       c.Query("code_challenge"),
			CodeChallengeMethod: c.Query("code_challenge_method"),
		}
		if p.ClientID == "" || p.RedirectURI == "" || p.ResponseType == "" {
			s.sendOAuthError(c, errorx.ErrInvalidRequest)
			return
		}
		gh := s.auth.GetGitHubOAuth()
		if gh == nil {
			s.sendOAuthError(c, errorx.ErrInvalidRequest)
			return
		}
		c.Redirect(http.StatusFound, gh.GetAuthURL(encodeGitHubState(p)))
		return
	}

	// Get client info from request
	clientID := c.Query("client_id")
	redirectURI := c.Query("redirect_uri")
	state := c.Query("state")
	responseType := c.Query("response_type")
	scope := c.Query("scope")

	// If it's a POST request, process the authorization
	if c.Request.Method == http.MethodPost {
		// Get parameters from form
		clientID = c.PostForm("client_id")
		redirectURI = c.PostForm("redirect_uri")
		state = c.PostForm("state")
		responseType = c.PostForm("response_type")
		scope = c.PostForm("scope")

		// Set query parameters for the OAuth service
		q := c.Request.URL.Query()
		q.Set("client_id", clientID)
		q.Set("redirect_uri", redirectURI)
		q.Set("state", state)
		q.Set("response_type", responseType)
		q.Set("scope", scope)
		c.Request.URL.RawQuery = q.Encode()

		resp, err := s.auth.Authorize(c.Request.Context(), c.Request)
		if err != nil {
			s.sendOAuthError(c, err)
			return
		}

		// Redirect to the client's redirect URI with the authorization code
		u, err := url.Parse(redirectURI)
		if err != nil {
			s.sendOAuthError(c, errorx.ErrInvalidRedirectURI)
			return
		}

		q = u.Query()
		q.Set("code", resp.Code)
		if resp.State != "" {
			q.Set("state", resp.State)
		}
		u.RawQuery = q.Encode()

		c.Redirect(http.StatusFound, u.String())
		return
	}

	// For GET requests, render the authorization page
	s.renderAuthorizationPage(c, clientID, redirectURI, state)
}

// handleOAuthToken handles the OAuth token endpoint
func (s *Server) handleOAuthToken(c *gin.Context) {
	resp, err := s.auth.Token(c.Request.Context(), c.Request)
	if err != nil {
		s.sendOAuthError(c, err)
		return
	}

	c.JSON(http.StatusOK, resp)
}

// handleOAuthRegister handles the OAuth client registration endpoint
func (s *Server) handleOAuthRegister(c *gin.Context) {
	resp, err := s.auth.Register(c.Request.Context(), c.Request)
	if err != nil {
		s.sendOAuthError(c, err)
		return
	}

	c.JSON(http.StatusCreated, resp)
}

// handleOAuthRevoke handles the OAuth token revocation endpoint
func (s *Server) handleOAuthRevoke(c *gin.Context) {
	if err := s.auth.Revoke(c.Request.Context(), c.Request); err != nil {
		s.sendOAuthError(c, err)
		return
	}

	c.Status(http.StatusOK)
}

// handleGitHubAuthorizeCallback completes the GitHub approval gate: verify the
// GitHub identity against the allowlist, then mint the MCP authorization code
// and redirect back to the client's redirect_uri.
func (s *Server) handleGitHubAuthorizeCallback(c *gin.Context) {
	if !s.auth.IsGitHubGateActive() {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		return
	}
	gh := s.auth.GetGitHubOAuth()
	if gh == nil {
		s.sendOAuthError(c, errorx.ErrInvalidRequest)
		return
	}
	extCode := c.Query("code")
	state := c.Query("state")
	if extCode == "" || state == "" {
		s.sendOAuthError(c, errorx.ErrInvalidRequest)
		return
	}
	p, ok := decodeGitHubState(state)
	if !ok {
		s.logger.Warn("github authorize callback: invalid state")
		s.sendOAuthError(c, errorx.ErrInvalidRequest)
		return
	}

	tokenResp, err := gh.ExchangeCode(c.Request.Context(), extCode)
	if err != nil {
		s.logger.Error("github authorize callback: token exchange failed", zap.Error(err))
		s.sendOAuthError(c, errorx.ErrInvalidGrant)
		return
	}
	userInfo, err := gh.GetUserInfo(c.Request.Context(), tokenResp.AccessToken)
	if err != nil {
		s.logger.Error("github authorize callback: user info failed", zap.Error(err))
		s.sendOAuthError(c, errorx.ErrInvalidRequest)
		return
	}

	allowed := false
	for _, login := range s.auth.GetGitHubAllowedLogins() {
		if userInfo.Username == login {
			allowed = true
			break
		}
	}
	if !allowed {
		s.logger.Warn("github account not allowed to authorize",
			zap.String("github_login", userInfo.Username))
		c.String(http.StatusForbidden, "GitHub account %q is not allowed to authorize this gateway.", userInfo.Username)
		return
	}

	// Re-issue the gateway authorization code through the internal OAuth
	// service: replay the original client params as the authorize request.
	q := url.Values{}
	q.Set("client_id", p.ClientID)
	q.Set("redirect_uri", p.RedirectURI)
	q.Set("response_type", p.ResponseType)
	if p.Scope != "" {
		q.Set("scope", p.Scope)
	}
	if p.CodeChallenge != "" {
		q.Set("code_challenge", p.CodeChallenge)
		if p.CodeChallengeMethod == "" {
			q.Set("code_challenge_method", "plain")
		} else {
			q.Set("code_challenge_method", p.CodeChallengeMethod)
		}
	}
	fake := c.Request.Clone(c.Request.Context())
	fake.Method = http.MethodPost
	fake.URL = &url.URL{Path: "/authorize", RawQuery: q.Encode()}
	resp, err := s.auth.Authorize(c.Request.Context(), fake)
	if err != nil {
		s.logger.Error("github authorize callback: internal authorize failed", zap.Error(err))
		s.sendOAuthError(c, err)
		return
	}

	u, err := url.Parse(p.RedirectURI)
	if err != nil {
		s.sendOAuthError(c, errorx.ErrInvalidRedirectURI)
		return
	}
	uq := u.Query()
	uq.Set("code", resp.Code)
	if p.ClientState != "" {
		uq.Set("state", p.ClientState)
	}
	u.RawQuery = uq.Encode()

	s.logger.Info("github-gated authorization approved",
		zap.String("github_login", userInfo.Username),
		zap.String("client_id", p.ClientID))
	c.Redirect(http.StatusFound, u.String())
}

// sendOAuthError sends an OAuth error response
func (s *Server) sendOAuthError(c *gin.Context, err error) {
	oauthErr := errorx.ConvertToOAuth2Error(err)
	c.JSON(oauthErr.HTTPStatus, gin.H{
		"error":             oauthErr.ErrorType,
		"error_description": oauthErr.ErrorDescription,
		"error_uri":         oauthErr.ErrorURI,
		"error_code":        oauthErr.ErrorCode,
	})
}

// isValidAccessToken checks if the request has a valid Bearer token
func (s *Server) isValidAccessToken(r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	if auth == "" {
		return false
	}
	parts := strings.Split(auth, " ")
	if len(parts) != 2 || parts[0] != "Bearer" || parts[1] == "" {
		return false
	}

	// Validate token using auth service
	err := s.auth.ValidateToken(r.Context(), parts[1])
	return err == nil
}
