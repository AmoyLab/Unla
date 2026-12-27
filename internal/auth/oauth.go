package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/amoylab/unla/internal/auth/storage"
	"github.com/amoylab/unla/internal/common/config"
	"github.com/amoylab/unla/internal/common/errorx"

	"github.com/google/uuid"
	"go.uber.org/zap"
	"golang.org/x/oauth2"
)

// oauth implements the auth.Auth interface
type oauth struct {
	logger *zap.Logger
	store  storage.Store
	issuer string
}

var _ OAuth2 = (*oauth)(nil)

func newOAuth(logger *zap.Logger, cfg config.OAuth2Config) (OAuth2, error) {
	store, err := storage.NewStore(logger, &cfg.Storage)
	if err != nil {
		return nil, fmt.Errorf("failed to create storage: %w", err)
	}

	return &oauth{
		logger: logger.Named("auth.oauth2"),
		issuer: cfg.Issuer,
		store:  store,
	}, nil
}

// ServerMetadata returns the OAuth2 server metadata
func (s *oauth) ServerMetadata(r *http.Request) map[string]interface{} {
	// TODO: extract to config file
	scheme := r.Header.Get("X-Forwarded-Proto")
	if scheme == "" {
		scheme = "http" // Default to http if no scheme is provided
	}
	baseURL := fmt.Sprintf("%s://%s", scheme, r.Host)
	return map[string]interface{}{
		"issuer":                 baseURL,
		"authorization_endpoint": fmt.Sprintf("%s/authorize", baseURL),
		"token_endpoint":         fmt.Sprintf("%s/token", baseURL),
		"registration_endpoint":  fmt.Sprintf("%s/register", baseURL),
		"revocation_endpoint":    fmt.Sprintf("%s/token", baseURL),
		"token_endpoint_auth_methods_supported": []string{
			"client_secret_basic",
			"client_secret_post",
			"none",
		},
		"response_types_supported": []string{
			"code",
		},
		"response_modes_supported": []string{
			"query",
		},
		"grant_types_supported": []string{
			"authorization_code",
			"refresh_token",
		},
		"code_challenge_methods_supported": []string{
			"S256",
		},
		"scopes_supported": []string{
			"openid",
			"profile",
			"email",
			"mcp:invoke",
		},
	}
}

// IsPublicClient reports whether a registered client is a public client.
// It is used by the gateway approval flow to reject an invalid PKCE request
// before sending the user to the external identity provider.
func (s *oauth) IsPublicClient(ctx context.Context, clientID string) (bool, error) {
	client, err := s.store.GetClient(ctx, clientID)
	if err != nil {
		return false, errorx.ErrInvalidClient
	}
	return client.IsPublicClient(), nil
}

// Authorize handles the authorization request
func (s *oauth) Authorize(ctx context.Context, r *http.Request) (*AuthorizationResponse, error) {
	// Get required parameters
	clientID := r.URL.Query().Get("client_id")
	redirectURI := r.URL.Query().Get("redirect_uri")
	responseType := r.URL.Query().Get("response_type")
	scope := r.URL.Query().Get("scope")
	resource := r.URL.Query().Get("resource")
	state := r.URL.Query().Get("state")
	codeChallenge := r.URL.Query().Get("code_challenge")
	codeChallengeMethod := r.URL.Query().Get("code_challenge_method")

	// Validate required parameters
	if clientID == "" || redirectURI == "" || responseType == "" {
		return nil, errorx.ErrMissingAuthorizationParameter
	}
	if resource == "" {
		return nil, errorx.ErrMissingAuthorizationParameter
	}
	parsedResource, err := url.Parse(resource)
	if err != nil || (parsedResource.Scheme != "http" && parsedResource.Scheme != "https") || parsedResource.Host == "" || parsedResource.RawQuery != "" || parsedResource.Fragment != "" || parsedResource.User != nil {
		return nil, errorx.ErrInvalidRequest
	}
	if resourcePrefix(resource) == "" {
		return nil, errorx.ErrInvalidRequest
	}

	// Validate response type
	if responseType != "code" {
		return nil, errorx.ErrUnsupportedGrantType
	}

	// Get client
	client, err := s.store.GetClient(ctx, clientID)
	if err != nil {
		return nil, errorx.ErrInvalidClient
	}

	// Validate redirect URI (exact match against the registered value)
	if !slices.Contains(client.RedirectURIs, redirectURI) {
		return nil, errorx.ErrInvalidRedirectURI
	}

	// PKCE policy: public clients (token_endpoint_auth_method "none") must
	// always use PKCE, and only S256 is accepted — RFC 7636 marks plain as
	// deprecated and it defeats the point of the challenge.
	if codeChallenge == "" {
		if client.IsPublicClient() {
			return nil, errorx.ErrMissingCodeChallenge
		}
	} else if codeChallengeMethod != "S256" {
		return nil, errorx.ErrUnsupportedCodeChallengeMethod
	}

	requestedScopes := strings.Fields(scope)
	for _, item := range requestedScopes {
		if item != "openid" && item != "profile" && item != "email" && item != "mcp:invoke" {
			return nil, errorx.ErrInvalidScope
		}
	}
	if len(requestedScopes) == 0 {
		requestedScopes = []string{"mcp:invoke"}
	}

	// Generate authorization code
	code := generateAuthorizationCode()
	expiresAt := time.Now().Add(10 * time.Minute).Unix()

	// Save authorization code
	authCode := &storage.AuthorizationCode{
		Code:                code,
		ClientID:            clientID,
		RedirectURI:         redirectURI,
		Resource:            resource,
		Scope:               requestedScopes,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		ExpiresAt:           expiresAt,
	}
	if err := s.store.SaveAuthorizationCode(ctx, authCode); err != nil {
		return nil, err
	}

	return &AuthorizationResponse{
		Code:  code,
		State: state,
	}, nil
}

// Token handles the token request
func (s *oauth) Token(ctx context.Context, r *http.Request) (*TokenResponse, error) {
	// Parse form data
	if err := r.ParseForm(); err != nil {
		return nil, errorx.ErrInvalidRequest
	}

	// Extract client credentials: HTTP Basic (client_secret_basic) takes
	// precedence, falling back to the form body (client_secret_post).
	clientID, clientSecret := extractClientCredentials(r)
	if clientID == "" {
		return nil, errorx.ErrInvalidClient
	}

	// Get client
	client, err := s.store.GetClient(ctx, clientID)
	if err != nil {
		return nil, errorx.ErrInvalidClient
	}

	// Client authentication depends on the registered type:
	// - public clients ("none") authenticate via PKCE, never a secret;
	// - confidential clients must present their secret (basic or post).
	if client.IsPublicClient() {
		if clientSecret != "" {
			return nil, errorx.ErrInvalidClient
		}
	} else {
		if clientSecret == "" ||
			subtle.ConstantTimeCompare([]byte(client.Secret), []byte(clientSecret)) != 1 {
			return nil, errorx.ErrInvalidClient
		}
	}

	switch grantType := r.PostForm.Get("grant_type"); grantType {
	case "authorization_code":
		return s.handleAuthorizationCodeGrant(ctx, r, client)
	case "refresh_token":
		return s.handleRefreshTokenGrant(ctx, r, client)
	default:
		return nil, errorx.ErrUnsupportedGrantType
	}
}

// extractClientCredentials returns the client_id/client_secret pair from an
// HTTP Basic Authorization header (RFC 6749 §2.3.1, form-urlencoded) or the
// request form body.
func extractClientCredentials(r *http.Request) (string, string) {
	if ah := r.Header.Get("Authorization"); strings.HasPrefix(ah, "Basic ") {
		if payload, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(ah, "Basic ")); err == nil {
			if idx := strings.IndexByte(string(payload), ':'); idx >= 0 {
				id, _ := url.QueryUnescape(string(payload[:idx]))
				secret, _ := url.QueryUnescape(string(payload[idx+1:]))
				return id, secret
			}
		}
	}
	return r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
}

type RegisterRequest struct {
	RedirectURIs    []string `json:"redirect_uris"`
	GrantTypes      []string `json:"grant_types"`
	ResponseTypes   []string `json:"response_types"`
	TokenAuthMethod string   `json:"token_endpoint_auth_method"`
	Scope           string   `json:"scope"`
}

// Register handles client registration
func (s *oauth) Register(ctx context.Context, r *http.Request) (*ClientRegistrationResponse, error) {
	var req RegisterRequest
	body := r.Body
	_, fileBacked := s.store.(*storage.FileStorage)
	if fileBacked {
		body = http.MaxBytesReader(nil, body, 16<<10)
	}
	decoder := json.NewDecoder(body)
	if err := decoder.Decode(&req); err != nil {
		return nil, errorx.ErrInvalidRequest
	}
	if fileBacked {
		if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
			return nil, errorx.ErrInvalidRequest
		}
	}

	// Validate required fields
	if len(req.RedirectURIs) == 0 {
		return nil, errorx.ErrInvalidRequest
	}

	// Set default values if not provided
	if len(req.GrantTypes) == 0 {
		req.GrantTypes = []string{"authorization_code", "refresh_token"}
	}
	if len(req.ResponseTypes) == 0 {
		req.ResponseTypes = []string{"code"}
	}
	if req.TokenAuthMethod == "" {
		req.TokenAuthMethod = "client_secret_basic"
	}
	if req.Scope == "" {
		req.Scope = "openid profile email"
	}

	// Validate token endpoint auth method; "none" registers a public client
	// (MCP default model) which must use PKCE instead of a client secret.
	switch req.TokenAuthMethod {
	case "none", "client_secret_basic", "client_secret_post":
	default:
		return nil, errorx.ErrInvalidRequest
	}

	// Generate client credentials
	clientID := uuid.New().String()
	clientSecret := ""
	if req.TokenAuthMethod != "none" {
		clientSecret = generateClientSecret()
	}

	// Create client
	client := &storage.Client{
		ID:              clientID,
		Secret:          clientSecret,
		RedirectURIs:    req.RedirectURIs,
		GrantTypes:      req.GrantTypes,
		ResponseTypes:   req.ResponseTypes,
		TokenAuthMethod: req.TokenAuthMethod,
		Scope:           req.Scope,
	}

	if err := s.store.CreateClient(ctx, client); err != nil {
		return nil, err
	}

	return &ClientRegistrationResponse{
		ClientID:                clientID,
		ClientSecret:            clientSecret,
		RedirectURIs:            req.RedirectURIs,
		GrantTypes:              req.GrantTypes,
		ResponseTypes:           req.ResponseTypes,
		TokenEndpointAuthMethod: req.TokenAuthMethod,
		Scope:                   req.Scope,
	}, nil
}

// Revoke handles token revocation
func (s *oauth) Revoke(ctx context.Context, r *http.Request) error {
	if err := r.ParseForm(); err != nil {
		return errorx.ErrInvalidRequest
	}

	token := r.PostForm.Get("token")

	// Get token
	if _, err := s.store.GetToken(ctx, token); err != nil {
		return errorx.ErrInvalidGrant
	}

	// Delete token
	return s.store.DeleteToken(ctx, token)
}

// handleAuthorizationCodeGrant handles the authorization code grant type
func (s *oauth) handleAuthorizationCodeGrant(ctx context.Context, r *http.Request, client *storage.Client) (*TokenResponse, error) {
	code := r.PostForm.Get("code")
	redirectURI := r.PostForm.Get("redirect_uri")
	codeVerifier := r.PostForm.Get("code_verifier")
	resource := r.PostForm.Get("resource")

	// Get authorization code
	authCode, err := s.store.GetAuthorizationCode(ctx, code)
	if err != nil {
		return nil, err
	}

	// Validate client ID and resource binding
	if authCode.ClientID != client.ID {
		return nil, errorx.ErrInvalidClient
	}
	if resource != "" && resource != authCode.Resource {
		return nil, errorx.ErrInvalidGrant
	}
	resource = authCode.Resource

	// Validate redirect URI (exact match against the registered value)
	if !slices.Contains(client.RedirectURIs, redirectURI) || authCode.RedirectURI != redirectURI {
		return nil, errorx.ErrInvalidRequest
	}

	// Validate code verifier if code challenge was provided
	if authCode.CodeChallenge != "" {
		if codeVerifier == "" {
			return nil, errorx.ErrInvalidRequest
		}

		// Compute challenge from verifier
		computedChallenge, err := computeCodeChallenge(codeVerifier, authCode.CodeChallengeMethod)
		if err != nil {
			return nil, err
		}

		// Verify the challenge matches
		if computedChallenge != authCode.CodeChallenge {
			return nil, errorx.ErrInvalidGrant
		}
	}

	// Authorization codes are single-use: a redeem attempt for an already
	// redeemed code revokes every token that code issued (RFC 6749 §4.1.2).
	if authCode.Redeemed {
		_ = s.store.DeleteTokensByAuthorizationCode(ctx, code)
		return nil, errorx.ErrAuthorizationCodeReused
	}

	// Generate access token
	accessToken := generateAccessToken()
	refreshToken := generateRefreshToken()
	expiresIn := int64(3600) // 1 hour

	// Save token and mark the code redeemed
	token := &storage.Token{
		AccessToken:       accessToken,
		TokenType:         "Bearer",
		RefreshToken:      refreshToken,
		ClientID:          client.ID,
		Resource:          authCode.Resource,
		Prefix:            resourcePrefix(authCode.Resource),
		Scope:             authCode.Scope,
		AuthorizationCode: code,
		ExpiresAt:         time.Now().Add(time.Duration(expiresIn) * time.Second).Unix(),
	}
	if err := s.store.RedeemAuthorizationCode(ctx, code, token); err != nil {
		if errors.Is(err, errorx.ErrAuthorizationCodeReused) {
			_ = s.store.DeleteTokensByAuthorizationCode(ctx, code)
		}
		return nil, err
	}

	return &TokenResponse{
		AccessToken:  accessToken,
		TokenType:    "Bearer",
		ExpiresIn:    expiresIn,
		RefreshToken: refreshToken,
		Scope:        strings.Join(authCode.Scope, " "),
	}, nil
}

// handleRefreshTokenGrant handles the refresh token grant type.
// Every refresh consumes the presented token and issues a fresh refresh token
// (rotation). Replaying an already-consumed refresh token revokes the client's
// whole token chain — public clients store refresh tokens client-side, so this
// bounds the blast radius of a leaked refresh token.
func (s *oauth) handleRefreshTokenGrant(ctx context.Context, r *http.Request, client *storage.Client) (*TokenResponse, error) {
	refreshToken := r.PostForm.Get("refresh_token")
	resource := r.PostForm.Get("resource")
	if refreshToken == "" {
		return nil, errorx.ErrInvalidRequest
	}

	expiresIn := int64(3600) // 1 hour
	var resp *TokenResponse

	err := s.store.RotateRefreshToken(ctx, refreshToken, func(old *storage.Token) (*storage.Token, error) {
		// Validate client
		if old.ClientID != client.ID {
			return nil, errorx.ErrInvalidClient
		}
		if resource != "" && resource != old.Resource {
			return nil, errorx.ErrInvalidGrant
		}
		resource = old.Resource

		// Generate new token pair; the old refresh token is dead after this.
		accessToken := generateAccessToken()
		newRefreshToken := generateRefreshToken()
		resp = &TokenResponse{
			AccessToken:  accessToken,
			TokenType:    "Bearer",
			ExpiresIn:    expiresIn,
			RefreshToken: newRefreshToken,
			Scope:        strings.Join(old.Scope, " "),
		}
		return &storage.Token{
			AccessToken:  accessToken,
			TokenType:    "Bearer",
			RefreshToken: newRefreshToken,
			ClientID:     client.ID,
			Resource:     old.Resource,
			Prefix:       old.Prefix,
			Scope:        old.Scope,
			ExpiresAt:    time.Now().Add(time.Duration(expiresIn) * time.Second).Unix(),
		}, nil
	})
	if err != nil {
		return nil, err
	}

	return resp, nil
}

// Helper functions

func generateAuthorizationCode() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func generateAccessToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func generateRefreshToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func generateClientSecret() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func requestResource(r *http.Request) string {
	scheme := r.Header.Get("X-Forwarded-Proto")
	if scheme == "" {
		scheme = "http"
	}
	host := r.Host
	if host == "" && r.URL != nil {
		host = r.URL.Host
	}
	return fmt.Sprintf("%s://%s", scheme, host)
}

func resourcePrefix(resource string) string {
	u, err := url.Parse(resource)
	if err != nil {
		return ""
	}
	path := strings.TrimSuffix(u.Path, "/")
	for _, suffix := range []string{"/mcp", "/sse", "/message"} {
		if strings.HasSuffix(path, suffix) {
			return strings.TrimSuffix(strings.TrimSuffix(path, suffix), "/")
		}
	}
	return ""
}

func computeCodeChallenge(codeVerifier string, method string) (string, error) {
	switch method {
	case "S256":
		return oauth2.S256ChallengeFromVerifier(codeVerifier), nil
	default:
		// plain is rejected: RFC 7636 deprecates it and it provides no
		// protection against authorization code interception.
		return "", errorx.ErrInvalidRequest
	}
}

// ValidateToken validates an access token
func (s *oauth) ValidateToken(ctx context.Context, token string, expectedPrefix ...string) error {
	// Get token from store
	tokenInfo, err := s.store.GetToken(ctx, token)
	if err != nil {
		return err
	}

	if !slices.Contains(tokenInfo.Scope, "mcp:invoke") {
		return errorx.ErrInvalidScope
	}
	if len(expectedPrefix) > 0 && (tokenInfo.Prefix == "" || tokenInfo.Prefix != expectedPrefix[0]) {
		return errorx.ErrInvalidGrant
	}

	// Check if token is expired
	if tokenInfo.ExpiresAt < time.Now().Unix() {
		// Delete expired token
		_ = s.store.DeleteToken(ctx, token)
		return errorx.ErrTokenExpired
	}

	return nil
}
