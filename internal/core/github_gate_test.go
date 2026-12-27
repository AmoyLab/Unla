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

			send := func(method, target string, body url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
				r := httptest.NewRequest(method, "https://gateway.example"+target, strings.NewReader(body.Encode()))
				if body != nil {
					r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}
				if cookie != nil {
					r.AddCookie(cookie)
				}
				w := httptest.NewRecorder()
				router.ServeHTTP(w, r)
				return w
			}

			require.Equal(t, http.StatusBadRequest, send(http.MethodGet, "/authorize", nil, nil).Code)
			require.Equal(t, http.StatusBadRequest, send(http.MethodPost, "/authorize", params, nil).Code)

			start := send(http.MethodGet, authorizeURL, nil, nil)
			require.Equal(t, http.StatusFound, start.Code)
			location, err := url.Parse(start.Header().Get("Location"))
			require.NoError(t, err)
			assert.Equal(t, "github.com", location.Hostname())
			state := location.Query().Get("state")
			require.NotEmpty(t, state)
			assert.Equal(t, params, server.githubAuthorizations.pending[state].params)
			cookies := start.Result().Cookies()
			require.Len(t, cookies, 1)
			assert.True(t, cookies[0].HttpOnly && cookies[0].Secure)
			assert.Equal(t, http.SameSiteLaxMode, cookies[0].SameSite)

			secondStart := send(http.MethodGet, authorizeURL, nil, nil)
			require.Equal(t, http.StatusFound, secondStart.Code)
			otherCookies := secondStart.Result().Cookies()
			require.Len(t, otherCookies, 1)
			assert.NotEqual(t, cookies[0].Name, otherCookies[0].Name)

			callbackURL := auth.GitHubGatewayCallbackPath + "?" + url.Values{
				"code": {"provider-test-code"}, "state": {state},
			}.Encode()
			require.Equal(t, http.StatusBadRequest, send(http.MethodGet, callbackURL, nil, nil).Code)
			require.Equal(t, http.StatusBadRequest, send(http.MethodGet, callbackURL, nil, otherCookies[0]).Code)
			callback := send(http.MethodGet, callbackURL, nil, cookies[0])
			require.Equal(t, tc.wantStatus, callback.Code)
			require.Zero(t, calls)
			retryStatus := http.StatusBadRequest
			if tc.wantStatus == http.StatusForbidden {
				retryStatus = http.StatusForbidden
			}
			require.Equal(t, retryStatus, send(http.MethodGet, callbackURL, nil, cookies[0]).Code)
			if tc.wantStatus != http.StatusOK {
				return
			}

			input := regexp.MustCompile(`name="state" value="([^"]+)"`).FindStringSubmatch(callback.Body.String())
			require.Len(t, input, 2)
			assert.Contains(t, callback.Body.String(), tc.login)
			approvalCookies := callback.Result().Cookies()
			require.Len(t, approvalCookies, 2)
			assert.Equal(t, cookies[0].Name, approvalCookies[0].Name)
			assert.Equal(t, -1, approvalCookies[0].MaxAge)
			assert.Equal(t, githubBrowserCookiePrefix+input[1], approvalCookies[1].Name)
			form := url.Values{"state": {input[1]}}
			require.Equal(t, http.StatusBadRequest, send(http.MethodPost, githubConfirmPath, form, cookies[0]).Code)
			approval := send(http.MethodPost, githubConfirmPath, form, approvalCookies[1])
			require.Equal(t, http.StatusSeeOther, approval.Code)
			redirect, err := url.Parse(approval.Header().Get("Location"))
			require.NoError(t, err)
			assert.Equal(t, "localhost:19487", redirect.Host)
			assert.Equal(t, "gateway-test-code", redirect.Query().Get("code"))
			assert.Equal(t, "client-state", redirect.Query().Get("state"))
			assert.Equal(t, "1", redirect.Query().Get("keep"))
			assert.Equal(t, http.StatusBadRequest, send(http.MethodPost, githubConfirmPath, form, approvalCookies[1]).Code)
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
	browserCookie := start.Result().Cookies()[0]

	callback := httptest.NewRequest(http.MethodGet, auth.GitHubGatewayCallbackPath+"?"+url.Values{"code": {"provider"}, "state": {githubURL.Query().Get("state")}}.Encode(), nil)
	callback.AddCookie(browserCookie)
	callbackResp := httptest.NewRecorder()
	router.ServeHTTP(callbackResp, callback)
	require.Equal(t, http.StatusOK, callbackResp.Code)
	approvalState := regexp.MustCompile(`name="state" value="([^"]+)"`).FindStringSubmatch(callbackResp.Body.String())[1]
	approvalCookie := callbackResp.Result().Cookies()[1]
	form := url.Values{"state": {approvalState}}

	first := httptest.NewRequest(http.MethodPost, "https://gateway.example"+githubConfirmPath, strings.NewReader(form.Encode()))
	first.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	first.AddCookie(approvalCookie)
	firstResp := httptest.NewRecorder()
	router.ServeHTTP(firstResp, first)
	require.Equal(t, http.StatusBadRequest, firstResp.Code)
	assert.Contains(t, firstResp.Body.String(), "retryable_test_failure")

	second := httptest.NewRequest(http.MethodPost, "https://gateway.example"+githubConfirmPath, strings.NewReader(form.Encode()))
	second.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	second.AddCookie(approvalCookie)
	secondResp := httptest.NewRecorder()
	router.ServeHTTP(secondResp, second)
	require.Equal(t, http.StatusSeeOther, secondResp.Code)
	assert.Contains(t, secondResp.Header().Get("Location"), "retry-code")
}

func authErrorForTest() error {
	return errorx.NewOAuth2Error("invalid_request", "retryable_test_failure", "temporary authorization validation failure", http.StatusBadRequest)
}

func TestGitHubApprovalExpiration(t *testing.T) {
	var store githubAuthorizationStore
	id := store.issue(githubAuthorization{browser: "test-browser"})
	flow := store.pending[id]
	flow.expiresAt = time.Now().Add(-time.Second)
	store.pending[id] = flow
	_, ok := store.consume(id, flow.browser, false)
	assert.False(t, ok)
	store.issue(githubAuthorization{browser: flow.browser})
	assert.NotContains(t, store.pending, id)
}
