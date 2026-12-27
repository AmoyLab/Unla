package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/amoylab/unla/internal/auth/storage"
	"github.com/amoylab/unla/internal/common/errorx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mustCreatePublicClient registers a public client (token_endpoint_auth_method "none").
func mustCreatePublicClient(t *testing.T, s storage.Store, id string, redirects ...string) *storage.Client {
	t.Helper()
	c := &storage.Client{ID: id, Secret: "", RedirectURIs: redirects, GrantTypes: []string{"authorization_code", "refresh_token"}, ResponseTypes: []string{"code"}, TokenAuthMethod: "none", Scope: "openid profile"}
	require.NoError(t, s.CreateClient(context.Background(), c))
	return c
}

func tokenRequest(t *testing.T, o *oauth, form url.Values, basic string) (*TokenResponse, error) {
	t.Helper()
	req, _ := http.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basic != "" {
		req.Header.Set("Authorization", "Basic "+basic)
	}
	require.NoError(t, req.ParseForm())
	return o.Token(context.Background(), req)
}

// publicAuthorize runs the authorize step for a public client with S256 PKCE.
func publicAuthorize(t *testing.T, o *oauth, clientID, redirectURI, codeChallenge string) *AuthorizationResponse {
	t.Helper()
	u := &url.URL{Path: "/authorize"}
	q := u.Query()
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("response_type", "code")
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")
	q.Set("resource", "http://localhost/gateway/test/mcp")
	q.Set("scope", "mcp:invoke")
	u.RawQuery = q.Encode()
	ar, err := o.Authorize(context.Background(), &http.Request{URL: u})
	require.NoError(t, err)
	return ar
}

// 验收 1: 注册公开 client 成功且不返回可用 secret
func TestRegister_PublicClient_NoSecret(t *testing.T) {
	o := newTestOAuth(t)

	body := `{"redirect_uris":["https://agent.meta.ai/api/hatch/oauth/callback"],"token_endpoint_auth_method":"none","client_name":"Muse"}`
	req, _ := http.NewRequest("POST", "/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := o.Register(context.Background(), req)
	require.NoError(t, err)
	require.NotEmpty(t, resp.ClientID)
	// omitempty secret must be omitted entirely from the JSON payload
	raw, err := json.Marshal(resp)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "client_secret")
	assert.Equal(t, "none", resp.TokenEndpointAuthMethod)

	// The stored client is public with no secret
	client, err := o.store.GetClient(context.Background(), resp.ClientID)
	require.NoError(t, err)
	assert.True(t, client.IsPublicClient())
	assert.Empty(t, client.Secret)

	// Unknown auth method is rejected
	req, _ = http.NewRequest("POST", "/register", strings.NewReader(`{"redirect_uris":["https://x/cb"],"token_endpoint_auth_method":"tls_client_auth"}`))
	req.Header.Set("Content-Type", "application/json")
	_, err = o.Register(context.Background(), req)
	assert.Error(t, err)

	// Confidential registrations keep returning a secret
	req, _ = http.NewRequest("POST", "/register", strings.NewReader(`{"redirect_uris":["https://x/cb"]}`))
	req.Header.Set("Content-Type", "application/json")
	resp2, err := o.Register(context.Background(), req)
	require.NoError(t, err)
	assert.NotEmpty(t, resp2.ClientSecret)
}

// 验收 1/2: 公开 client 的 token 端点不需要 secret（带 secret 反而拒绝）
func TestPublicClient_TokenEndpoint_SecretRejected(t *testing.T) {
	o := newTestOAuth(t)
	mustCreatePublicClient(t, o.store, "pub-1", "http://app/cb")

	codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge, err := computeCodeChallenge(codeVerifier, "S256")
	require.NoError(t, err)
	ar := publicAuthorize(t, o, "pub-1", "http://app/cb", challenge)

	// With a secret presented → invalid_client
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", "pub-1")
	form.Set("client_secret", "should-not-be-here")
	form.Set("code", ar.Code)
	form.Set("redirect_uri", "http://app/cb")
	form.Set("code_verifier", codeVerifier)
	_, err = tokenRequest(t, o, form, "")
	assert.ErrorIs(t, err, errorx.ErrInvalidClient)

	// Without secret but with wrong verifier → passes client auth, fails PKCE
	form.Set("client_secret", "")
	form.Set("code_verifier", "wrong-verifier-12345678901234567890123")
	_, err = tokenRequest(t, o, form, "")
	assert.ErrorIs(t, err, errorx.ErrInvalidGrant)
}

// 验收 2: 公开 client 不带 code_challenge 被拒绝；plain 被拒绝
func TestPublicClient_PKCERequired(t *testing.T) {
	o := newTestOAuth(t)
	mustCreatePublicClient(t, o.store, "pub-2", "http://app/cb")

	// No code_challenge at all → rejected
	u := &url.URL{Path: "/authorize"}
	q := u.Query()
	q.Set("client_id", "pub-2")
	q.Set("redirect_uri", "http://app/cb")
	q.Set("response_type", "code")
	u.RawQuery = q.Encode()
	_, err := o.Authorize(context.Background(), &http.Request{URL: u})
	assert.Error(t, err)

	// plain method → rejected
	q.Set("code_challenge", "whatever-challenge")
	q.Set("code_challenge_method", "plain")
	u.RawQuery = q.Encode()
	_, err = o.Authorize(context.Background(), &http.Request{URL: u})
	assert.Error(t, err)

	// S256 → accepted
	publicAuthorize(t, o, "pub-2", "http://app/cb", "some-challenge")

	// confidential clients may omit PKCE but plain is still rejected
	mustCreateClient(t, o.store, "cli-1", "sec-1", "http://app/callback")
	q2 := (&url.URL{Path: "/authorize"}).Query()
	q2.Set("client_id", "cli-1")
	q2.Set("redirect_uri", "http://app/callback")
	q2.Set("response_type", "code")
	q2.Set("resource", "http://localhost/gateway/test/mcp")
	q2.Set("scope", "mcp:invoke")
	u2 := &url.URL{Path: "/authorize", RawQuery: q2.Encode()}
	_, err = o.Authorize(context.Background(), &http.Request{URL: u2})
	assert.NoError(t, err) // confidential without PKCE still works

	q2.Set("code_challenge", "whatever-challenge")
	q2.Set("code_challenge_method", "plain")
	u2.RawQuery = q2.Encode()
	_, err = o.Authorize(context.Background(), &http.Request{URL: u2})
	assert.Error(t, err)
}

// 验收 3: 公开 client 完整流程（正确 verifier 成功，错误 verifier 拒绝）
func TestPublicClient_FullFlow(t *testing.T) {
	o := newTestOAuth(t)
	mustCreatePublicClient(t, o.store, "pub-3", "http://app/cb")

	codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge, err := computeCodeChallenge(codeVerifier, "S256")
	require.NoError(t, err)
	ar := publicAuthorize(t, o, "pub-3", "http://app/cb", challenge)

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", "pub-3")
	form.Set("code", ar.Code)
	form.Set("redirect_uri", "http://app/cb")
	form.Set("code_verifier", codeVerifier)

	tr, err := tokenRequest(t, o, form, "")
	require.NoError(t, err)
	assert.NotEmpty(t, tr.AccessToken)
	assert.NotEmpty(t, tr.RefreshToken)
	// token validates
	assert.NoError(t, o.ValidateToken(context.Background(), tr.AccessToken))

	// wrong verifier on a fresh code → rejected
	ar2 := publicAuthorize(t, o, "pub-3", "http://app/cb", challenge)
	form.Set("code", ar2.Code)
	form.Set("code_verifier", "wrong-verifier-12345678901234567890123")
	_, err = tokenRequest(t, o, form, "")
	assert.ErrorIs(t, err, errorx.ErrInvalidGrant)
}

// 验收 4: redirect_uri 必须与注册值逐字相等
func TestRedirectURI_ExactMatch(t *testing.T) {
	o := newTestOAuth(t)
	mustCreatePublicClient(t, o.store, "pub-4", "http://app/cb")

	// Prefix-ish variants are all rejected at authorize
	for _, bad := range []string{"http://app/cb/", "http://app/cb/extra", "http://app/cb?x=1", "http://evil/cb"} {
		u := &url.URL{Path: "/authorize"}
		q := u.Query()
		q.Set("client_id", "pub-4")
		q.Set("redirect_uri", bad)
		q.Set("response_type", "code")
		q.Set("code_challenge", "challenge")
		q.Set("code_challenge_method", "S256")
		q.Set("resource", "http://localhost/gateway/test/mcp")
		q.Set("scope", "mcp:invoke")
		u.RawQuery = q.Encode()
		_, err := o.Authorize(context.Background(), &http.Request{URL: u})
		assert.ErrorIs(t, err, errorx.ErrInvalidRedirectURI, "redirect %q must be rejected", bad)
	}

	// Exact match passes and issues a code
	publicAuthorize(t, o, "pub-4", "http://app/cb", "challenge")

	// Token stage: redirect_uri differing from the issued one → rejected
	ar := publicAuthorize(t, o, "pub-4", "http://app/cb", "challenge")
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", "pub-4")
	form.Set("code", ar.Code)
	form.Set("redirect_uri", "http://app/cb/")
	form.Set("code_verifier", "whatever-verifier-12345678901234567890")
	_, err := tokenRequest(t, o, form, "")
	assert.Error(t, err)
}

// 验收 5: 授权码重复使用 → 第二次拒绝，且吊销该码已签发的 token
func TestAuthorizationCode_SingleUse_RevokesTokens(t *testing.T) {
	o := newTestOAuth(t)
	mustCreatePublicClient(t, o.store, "pub-5", "http://app/cb")

	codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge, err := computeCodeChallenge(codeVerifier, "S256")
	require.NoError(t, err)
	ar := publicAuthorize(t, o, "pub-5", "http://app/cb", challenge)

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", "pub-5")
	form.Set("code", ar.Code)
	form.Set("redirect_uri", "http://app/cb")
	form.Set("code_verifier", codeVerifier)

	tr, err := tokenRequest(t, o, form, "")
	require.NoError(t, err)

	// Second redemption of the same code → rejected
	_, err = tokenRequest(t, o, form, "")
	assert.ErrorIs(t, err, errorx.ErrAuthorizationCodeReused)

	// The token issued from the reused code is revoked
	assert.Error(t, o.ValidateToken(context.Background(), tr.AccessToken))
}

// 验收 6: refresh 轮换 + 重放检测吊销整条链
func TestRefreshRotation_ReplayRevokesChain(t *testing.T) {
	o := newTestOAuth(t)
	mustCreatePublicClient(t, o.store, "pub-6", "http://app/cb")

	codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge, err := computeCodeChallenge(codeVerifier, "S256")
	require.NoError(t, err)
	ar := publicAuthorize(t, o, "pub-6", "http://app/cb", challenge)

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", "pub-6")
	form.Set("code", ar.Code)
	form.Set("redirect_uri", "http://app/cb")
	form.Set("code_verifier", codeVerifier)

	tr1, err := tokenRequest(t, o, form, "")
	require.NoError(t, err)

	// First refresh rotates the tokens
	refreshForm := url.Values{}
	refreshForm.Set("grant_type", "refresh_token")
	refreshForm.Set("client_id", "pub-6")
	refreshForm.Set("refresh_token", tr1.RefreshToken)
	refreshForm.Set("resource", "http://localhost/gateway/test/mcp")
	tr2, err := tokenRequest(t, o, refreshForm, "")
	require.NoError(t, err)
	assert.NotEmpty(t, tr2.RefreshToken)
	assert.NotEqual(t, tr1.RefreshToken, tr2.RefreshToken)

	// New refresh token works (second rotation)
	refreshForm.Set("refresh_token", tr2.RefreshToken)
	tr3, err := tokenRequest(t, o, refreshForm, "")
	require.NoError(t, err)

	// Replaying tr1 → rejected and the whole chain is revoked
	refreshForm.Set("refresh_token", tr1.RefreshToken)
	_, err = tokenRequest(t, o, refreshForm, "")
	assert.ErrorIs(t, err, errorx.ErrRefreshTokenReplay)

	// All tokens of the client are gone: latest access token no longer validates
	assert.Error(t, o.ValidateToken(context.Background(), tr1.AccessToken))
	assert.Error(t, o.ValidateToken(context.Background(), tr3.AccessToken))

	// Even tr3's refresh token is dead
	refreshForm.Set("refresh_token", tr3.RefreshToken)
	_, err = tokenRequest(t, o, refreshForm, "")
	assert.Error(t, err)
}

// 验收 7: confidential client 现有流程不受影响（client_secret_post / basic / 无 PKCE）
func TestConfidential_Flow_Unchanged(t *testing.T) {
	o := newTestOAuth(t)
	mustCreateClient(t, o.store, "conf-1", "sec-1", "http://app/cb")

	// Authorize without PKCE (mint-token.sh style)
	u := &url.URL{Path: "/authorize"}
	q := u.Query()
	q.Set("client_id", "conf-1")
	q.Set("redirect_uri", "http://app/cb")
	q.Set("response_type", "code")
	q.Set("resource", "http://localhost/gateway/test/mcp")
	q.Set("scope", "mcp:invoke")
	u.RawQuery = q.Encode()
	ar, err := o.Authorize(context.Background(), &http.Request{URL: u})
	require.NoError(t, err)

	// client_secret_post
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", "conf-1")
	form.Set("client_secret", "sec-1")
	form.Set("code", ar.Code)
	form.Set("redirect_uri", "http://app/cb")
	tr, err := tokenRequest(t, o, form, "")
	require.NoError(t, err)
	assert.NotEmpty(t, tr.AccessToken)

	// Wrong secret → invalid_client
	ar, err = o.Authorize(context.Background(), &http.Request{URL: u})
	require.NoError(t, err)
	form.Set("code", ar.Code)
	form.Set("client_secret", "wrong")
	_, err = tokenRequest(t, o, form, "")
	assert.ErrorIs(t, err, errorx.ErrInvalidClient)

	// client_secret_basic also works
	ar, err = o.Authorize(context.Background(), &http.Request{URL: u})
	require.NoError(t, err)
	form.Set("client_secret", "")
	form.Set("code", ar.Code)
	_, err = tokenRequest(t, o, form, base64Basic("conf-1", "sec-1"))
	assert.NoError(t, err)
}

func base64Basic(id, secret string) string {
	return base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(id) + ":" + url.QueryEscape(secret)))
}
