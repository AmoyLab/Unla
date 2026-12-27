package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/amoylab/unla/internal/auth"
	"github.com/amoylab/unla/internal/common/errorx"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeGitHubOAuth struct {
	login string
}

func (f *fakeGitHubOAuth) GetAuthURL(state string) string {
	return "https://github.com/login/oauth/authorize?state=" + url.QueryEscape(state)
}

func (f *fakeGitHubOAuth) ExchangeCode(_ context.Context, _ string) (*auth.ExternalTokenResponse, error) {
	return &auth.ExternalTokenResponse{AccessToken: "test-token"}, nil
}

func (f *fakeGitHubOAuth) GetUserInfo(_ context.Context, _ string) (*auth.ExternalUserInfo, error) {
	return &auth.ExternalUserInfo{Username: f.login, Provider: "github"}, nil
}

type gatedAuthService struct {
	*mockAuthService
	gh           auth.ExternalOAuth
	publicClient bool
}

func (g *gatedAuthService) IsPublicClient(ctx context.Context, clientID string) (bool, error) {
	return g.publicClient, nil
}

func (g *gatedAuthService) GetGitHubOAuth() auth.ExternalOAuth {
	return g.gh
}

func TestGitHubGatewayApproval(t *testing.T) {
	gin.SetMode(gin.TestMode)
	params := url.Values{
		"client_id":             {"test-client"},
		"redirect_uri":          {"http://localhost:19487/callback?keep=1"},
		"response_type":         {"code"},
		"scope":                 {"openid profile email"},
		"state":                 {"client-state"},
		"code_challenge":        {"test-challenge"},
		"code_challenge_method": {"S256"},
	}
	authorizeURL := "/authorize?" + params.Encode()

	for _, tc := range []struct {
		name, login string
		wantStatus  int
	}{
		{"allowed", "Allowed-Login", http.StatusOK},
		{"denied", "other-login", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			mockAuth := &mockAuthService{
				githubGateActive:    true,
				githubAllowedLogins: []string{"allowed-login"},
				authorize: func(_ context.Context, r *http.Request) (*auth.AuthorizationResponse, error) {
					calls++
					assert.Equal(t, params, r.URL.Query())
					return &auth.AuthorizationResponse{Code: "gateway-test-code", State: r.URL.Query().Get("state")}, nil
				},
			}
			server := &Server{auth: &gatedAuthService{mockAuthService: mockAuth, gh: &fakeGitHubOAuth{login: tc.login}}}
			router := gin.New()
			router.LoadHTMLFiles("../../assets/templates/authorize.html")
			router.GET("/authorize", server.handleOAuthAuthorize)
			router.POST("/authorize", server.handleOAuthAuthorize)
			router.GET(auth.GitHubGatewayCallbackPath, server.handleGitHubAuthorizeCallback)
			router.POST(githubConfirmPath, server.handleGitHubAuthorizeConfirm)

			send := func(method, target string, body url.Values) *httptest.ResponseRecorder {
				r := httptest.NewRequest(method, "https://gateway.example"+target, strings.NewReader(body.Encode()))
				if body != nil {
					r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}
				w := httptest.NewRecorder()
				router.ServeHTTP(w, r)
				return w
			}

			require.Equal(t, http.StatusBadRequest, send(http.MethodGet, "/authorize", nil).Code)
			require.Equal(t, http.StatusBadRequest, send(http.MethodPost, "/authorize", params).Code)

			start := send(http.MethodGet, authorizeURL, nil)
			require.Equal(t, http.StatusFound, start.Code)
			location, err := url.Parse(start.Header().Get("Location"))
			require.NoError(t, err)
			assert.Equal(t, "github.com", location.Hostname())
			state := location.Query().Get("state")
			require.NotEmpty(t, state)
			assert.Equal(t, params, server.githubAuthorizations.pending[state].params)
			assert.Empty(t, start.Result().Cookies(), "GitHub gate must not require browser cookies")

			secondStart := send(http.MethodGet, authorizeURL, nil)
			require.Equal(t, http.StatusFound, secondStart.Code)
			assert.Empty(t, secondStart.Result().Cookies())

			callbackURL := auth.GitHubGatewayCallbackPath + "?" + url.Values{
				"code": {"provider-test-code"}, "state": {state},
			}.Encode()
			callback := send(http.MethodGet, callbackURL, nil)
			require.Equal(t, tc.wantStatus, callback.Code)
			require.Zero(t, calls)
			if tc.wantStatus != http.StatusOK {
				return
			}

			input := regexp.MustCompile(`name="state" value="([^"]+)"`).FindStringSubmatch(callback.Body.String())
			require.Len(t, input, 2)
			assert.Contains(t, callback.Body.String(), tc.login)
			assert.Empty(t, callback.Result().Cookies())
			form := url.Values{"state": {input[1]}}
			approval := send(http.MethodPost, githubConfirmPath, form)
			require.Equal(t, http.StatusOK, approval.Code)
			assert.Contains(t, approval.Header().Get("Content-Type"), "text/html")
			assert.Contains(t, approval.Body.String(), "meta http-equiv=\"refresh\"")
			assert.Contains(t, approval.Body.String(), "window.location.replace")
			assert.Contains(t, approval.Body.String(), "gateway-test-code")
			redirect, err := url.Parse("http://localhost:19487/callback?code=gateway-test-code&state=client-state&keep=1")
			require.NoError(t, err)
			assert.Equal(t, "localhost:19487", redirect.Host)
			assert.Equal(t, "gateway-test-code", redirect.Query().Get("code"))
			assert.Equal(t, "client-state", redirect.Query().Get("state"))
			assert.Equal(t, "1", redirect.Query().Get("keep"))
			duplicate := send(http.MethodPost, githubConfirmPath, form)
			assert.Equal(t, http.StatusOK, duplicate.Code)
			assert.Contains(t, duplicate.Body.String(), "window.location.replace")
			assert.Contains(t, duplicate.Body.String(), "gateway-test-code")
			assert.Equal(t, 1, calls)
		})
	}
}

func TestGitHubPublicClientPKCEPreflight(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mockAuth := &mockAuthService{githubGateActive: true}
	server := &Server{auth: &gatedAuthService{mockAuthService: mockAuth, gh: &fakeGitHubOAuth{login: "allowed-login"}, publicClient: true}}
	router := gin.New()
	router.GET("/authorize", server.handleOAuthAuthorize)

	withoutPKCE := httptest.NewRequest(http.MethodGet, "https://gateway.example/authorize?client_id=public&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&response_type=code", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, withoutPKCE)
	require.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "missing_code_challenge")
	assert.NotContains(t, w.Header().Get("Location"), "github.com")

	plain := httptest.NewRequest(http.MethodGet, "https://gateway.example/authorize?client_id=public&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&response_type=code&code_challenge=x&code_challenge_method=plain", nil)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, plain)
	require.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "unsupported_code_challenge_method")
}

func TestGitHubConfirmFailureCanRetry(t *testing.T) {
	gin.SetMode(gin.TestMode)
	calls := 0
	mockAuth := &mockAuthService{
		githubGateActive:    true,
		githubAllowedLogins: []string{"allowed-login"},
		authorize: func(context.Context, *http.Request) (*auth.AuthorizationResponse, error) {
			calls++
			if calls == 1 {
				return nil, authErrorForTest()
			}
			return &auth.AuthorizationResponse{Code: "retry-code", State: "s"}, nil
		},
	}
	server := &Server{auth: &gatedAuthService{mockAuthService: mockAuth, gh: &fakeGitHubOAuth{login: "allowed-login"}}}
	router := gin.New()
	router.LoadHTMLFiles("../../assets/templates/authorize.html")
	router.GET("/authorize", server.handleOAuthAuthorize)
	router.GET(auth.GitHubGatewayCallbackPath, server.handleGitHubAuthorizeCallback)
	router.POST(githubConfirmPath, server.handleGitHubAuthorizeConfirm)

	params := url.Values{"client_id": {"confidential"}, "redirect_uri": {"http://localhost/cb"}, "response_type": {"code"}, "code_challenge": {"challenge"}, "code_challenge_method": {"S256"}}
	req := httptest.NewRequest(http.MethodGet, "https://gateway.example/authorize?"+params.Encode(), nil)
	start := httptest.NewRecorder()
	router.ServeHTTP(start, req)
	require.Equal(t, http.StatusFound, start.Code)
	state := start.Header().Get("Location")
	githubURL, err := url.Parse(state)
	require.NoError(t, err)
	assert.Empty(t, start.Result().Cookies())

	callback := httptest.NewRequest(http.MethodGet, auth.GitHubGatewayCallbackPath+"?"+url.Values{"code": {"provider"}, "state": {githubURL.Query().Get("state")}}.Encode(), nil)
	callbackResp := httptest.NewRecorder()
	router.ServeHTTP(callbackResp, callback)
	require.Equal(t, http.StatusOK, callbackResp.Code)
	approvalState := regexp.MustCompile(`name="state" value="([^"]+)"`).FindStringSubmatch(callbackResp.Body.String())[1]
	assert.Empty(t, callbackResp.Result().Cookies())
	form := url.Values{"state": {approvalState}}

	first := httptest.NewRequest(http.MethodPost, "https://gateway.example"+githubConfirmPath, strings.NewReader(form.Encode()))
	first.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	firstResp := httptest.NewRecorder()
	router.ServeHTTP(firstResp, first)
	require.Equal(t, http.StatusBadRequest, firstResp.Code)
	assert.Contains(t, firstResp.Body.String(), "retryable_test_failure")

	second := httptest.NewRequest(http.MethodPost, "https://gateway.example"+githubConfirmPath, strings.NewReader(form.Encode()))
	second.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	secondResp := httptest.NewRecorder()
	router.ServeHTTP(secondResp, second)
	require.Equal(t, http.StatusOK, secondResp.Code)
	assert.Contains(t, secondResp.Body.String(), "window.location.replace")
	assert.Contains(t, secondResp.Body.String(), "retry-code")
}

func authErrorForTest() error {
	return errorx.NewOAuth2Error("invalid_request", "retryable_test_failure", "temporary authorization validation failure", http.StatusBadRequest)
}

func TestGitHubApprovalExpiration(t *testing.T) {
	var store githubAuthorizationStore
	id := store.issue(githubAuthorization{})
	flow := store.pending[id]
	flow.expiresAt = time.Now().Add(-time.Second)
	store.pending[id] = flow
	_, ok := store.consume(id, false)
	assert.False(t, ok)
	store.issue(githubAuthorization{})
	assert.NotContains(t, store.pending, id)
}
