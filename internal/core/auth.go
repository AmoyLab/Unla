package core

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/amoylab/unla/internal/common/cnst"
	"github.com/amoylab/unla/internal/common/config"

	"github.com/amoylab/unla/internal/common/errorx"
	"github.com/gin-gonic/gin"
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

func staticBearerChallenge() string {
	return `Bearer realm="Unla MCP", error="invalid_token"`
}

func bearerTokenFromRequest(r *http.Request) (string, bool) {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
		return "", false
	}
	return parts[1], true
}

func validateStaticBearerToken(r *http.Request, authCfg *config.Auth, prefix string, now time.Time) (string, bool) {
	token, ok := bearerTokenFromRequest(r)
	if !ok || authCfg == nil || authCfg.Mode != cnst.AuthModeBearer {
		return "", false
	}
	sum := sha256.Sum256([]byte(token))
	computed := "sha256:" + hex.EncodeToString(sum[:])
	matchedID := ""
	for _, item := range authCfg.Tokens {
		validPrefix := item.Prefix == prefix
		validHash := subtle.ConstantTimeCompare([]byte(item.TokenHash), []byte(computed)) == 1
		validExpiry := item.ExpiresAt == nil || item.ExpiresAt.After(now)
		if validPrefix && validHash && validExpiry {
			matchedID = item.ID
		}
	}
	return matchedID, matchedID != ""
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
		"resource":                 resource,
		"authorization_servers":    []string{baseURL},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         []string{"openid", "profile", "email"},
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

// handleOAuthAuthorize handles the OAuth authorization endpoint
func (s *Server) handleOAuthAuthorize(c *gin.Context) {
	if s.auth.IsGitHubGateActive() {
		s.startGitHubAuthorization(c)
		return
	}

	// Get client info from request
	clientID := c.Query("client_id")
	redirectURI := c.Query("redirect_uri")
	state := c.Query("state")
	responseType := c.Query("response_type")
	scope := c.Query("scope")
	resource := c.Query("resource")

	// If it's a POST request, process the authorization
	if c.Request.Method == http.MethodPost {
		// Get parameters from form
		clientID = c.PostForm("client_id")
		redirectURI = c.PostForm("redirect_uri")
		state = c.PostForm("state")
		responseType = c.PostForm("response_type")
		scope = c.PostForm("scope")
		resource = c.PostForm("resource")
		codeChallenge := c.PostForm("code_challenge")
		codeChallengeMethod := c.PostForm("code_challenge_method")

		// Set query parameters for the OAuth service
		q := c.Request.URL.Query()
		q.Set("client_id", clientID)
		q.Set("redirect_uri", redirectURI)
		q.Set("state", state)
		q.Set("response_type", responseType)
		q.Set("scope", scope)
		q.Set("resource", resource)
		q.Set("code_challenge", codeChallenge)
		q.Set("code_challenge_method", codeChallengeMethod)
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

// isValidAccessToken checks if an OAuth Bearer token is valid.
func (s *Server) isValidAccessToken(r *http.Request, prefix ...string) bool {
	token, ok := bearerTokenFromRequest(r)
	if !ok {
		return false
	}
	return s.auth.ValidateToken(r.Context(), token, prefix...) == nil
}
