package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"go.uber.org/zap"

	"github.com/amoylab/unla/internal/common/config"
	"github.com/amoylab/unla/internal/common/errorx"
)

const GitHubGatewayCallbackPath = "/authorize/github/callback"

// Auth defines the authentication oauth interface
type Auth interface {
	OAuth2
	IsOAuth2Enabled() bool
	GetOAuth2CORS() *config.CORSConfig
	GetGoogleOAuth() ExternalOAuth
	GetGitHubOAuth() ExternalOAuth
	IsGoogleOAuthEnabled() bool
	IsGitHubOAuthEnabled() bool
	// IsGitHubGateActive reports whether GitHub login is required to approve
	// gateway authorizations (GitHub OAuth configured with allowed logins).
	IsGitHubGateActive() bool
	// GetGitHubAllowedLogins returns the GitHub accounts allowed to approve
	// gateway authorizations.
	GetGitHubAllowedLogins() []string
}

type OAuth2 interface {
	// ServerMetadata returns the server metadata
	ServerMetadata(r *http.Request) map[string]interface{}

	// IsPublicClient reports whether a registered client uses token endpoint
	// authentication method "none".
	IsPublicClient(ctx context.Context, clientID string) (bool, error)

	// Authorize handles the authorization request
	Authorize(ctx context.Context, r *http.Request) (*AuthorizationResponse, error)

	// Token handles the token request
	Token(ctx context.Context, r *http.Request) (*TokenResponse, error)

	// Register handles client registration
	Register(ctx context.Context, r *http.Request) (*ClientRegistrationResponse, error)

	// Revoke handles token revocation
	Revoke(ctx context.Context, r *http.Request) error

	// ValidateToken validates an access token
	ValidateToken(ctx context.Context, token string, expectedPrefix ...string) error
}

// AuthorizationResponse represents the response from the authorization endpoint
type AuthorizationResponse struct {
	Code  string
	State string
}

// TokenResponse represents the response from the token endpoint
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// ClientRegistrationResponse represents the response from the client registration endpoint
type ClientRegistrationResponse struct {
	ClientID                string   `json:"client_id"`
	ClientSecret            string   `json:"client_secret,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	Scope                   string   `json:"scope"`
}

type auth struct {
	OAuth2
	cfg         config.AuthConfig
	googleOAuth *GoogleOAuth
	githubOAuth *GitHubOAuth
}

// NewAuth creates a new auth oauth based on the configuration
func NewAuth(logger *zap.Logger, cfg config.AuthConfig) (Auth, error) {
	a := &auth{
		cfg: cfg,
	}
	if cfg.OAuth2 != nil {
		oauth2, err := newOAuth(logger, *cfg.OAuth2)
		if err != nil {
			return nil, err
		}
		a.OAuth2 = oauth2
	}
	if cfg.Google != nil {
		a.googleOAuth = NewGoogleOAuth(logger, *cfg.Google)
	}
	if cfg.GitHub != nil {
		a.githubOAuth = NewGitHubOAuth(logger, *cfg.GitHub)
		if a.IsGitHubGateActive() {
			callback, err := url.Parse(cfg.GitHub.RedirectURI)
			if err != nil || callback.Hostname() == "" || callback.User != nil ||
				(callback.Scheme != "https" && callback.Scheme != "http") ||
				callback.Path != GitHubGatewayCallbackPath || callback.RawQuery != "" ||
				callback.ForceQuery || callback.Fragment != "" {
				return nil, fmt.Errorf("gateway GitHub redirect_uri must be an absolute HTTP(S) URL at %s", GitHubGatewayCallbackPath)
			}
		}
	}
	return a, nil
}

// IsOAuth2Enabled returns true if OAuth2 is enabled
func (a *auth) IsOAuth2Enabled() bool {
	return a.cfg.OAuth2 != nil
}

// GetOAuth2CORS returns the OAuth2 CORS configuration
func (a *auth) GetOAuth2CORS() *config.CORSConfig {
	return a.cfg.CORS
}

// ValidateToken validates an access token
func (a *auth) ValidateToken(ctx context.Context, token string, expectedPrefix ...string) error {
	if a.OAuth2 == nil {
		return errorx.ErrOAuth2NotEnabled
	}

	return a.OAuth2.ValidateToken(ctx, token, expectedPrefix...)
}

// GetGoogleOAuth returns the Google OAuth provider
func (a *auth) GetGoogleOAuth() ExternalOAuth {
	return a.googleOAuth
}

// GetGitHubOAuth returns the GitHub OAuth provider
func (a *auth) GetGitHubOAuth() ExternalOAuth {
	return a.githubOAuth
}

// IsGitHubGateActive returns true when the GitHub approval gate is active:
// GitHub OAuth is configured and at least one allowed login is set.
func (a *auth) IsGitHubGateActive() bool {
	return a.IsOAuth2Enabled() && a.IsGitHubOAuthEnabled() &&
		strings.TrimSpace(a.cfg.GitHub.ClientID) != "" &&
		strings.TrimSpace(a.cfg.GitHub.ClientSecret) != "" &&
		strings.TrimSpace(a.cfg.GitHub.RedirectURI) != "" &&
		len(a.cfg.GitHub.AllowedLogins) > 0
}

// GetGitHubAllowedLogins returns the GitHub accounts allowed to approve
// gateway authorizations.
func (a *auth) GetGitHubAllowedLogins() []string {
	if a.cfg.GitHub == nil {
		return nil
	}
	return a.cfg.GitHub.AllowedLogins
}

// IsGoogleOAuthEnabled returns true if Google OAuth is enabled
func (a *auth) IsGoogleOAuthEnabled() bool {
	return a.cfg.Google != nil && a.googleOAuth != nil &&
		a.cfg.Google.ClientID != "" && a.cfg.Google.ClientSecret != ""
}

// IsGitHubOAuthEnabled returns true if GitHub OAuth is enabled
func (a *auth) IsGitHubOAuthEnabled() bool {
	return a.cfg.GitHub != nil && a.githubOAuth != nil &&
		a.cfg.GitHub.ClientID != "" && a.cfg.GitHub.ClientSecret != ""
}
