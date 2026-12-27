package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/amoylab/unla/internal/auth"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"go.uber.org/zap"
)

type fakeGitHubOAuth struct {
	tokenResp *auth.ExternalTokenResponse
	tokenErr  error
	userInfo  *auth.ExternalUserInfo
	userErr   error
}

func (f *fakeGitHubOAuth) GetAuthURL(state string) string {
	return "https://github.com/login/oauth/authorize?state=" + state
}

func (f *fakeGitHubOAuth) ExchangeCode(ctx context.Context, code string) (*auth.ExternalTokenResponse, error) {
	return f.tokenResp, f.tokenErr
}

func (f *fakeGitHubOAuth) GetUserInfo(ctx context.Context, accessToken string) (*auth.ExternalUserInfo, error) {
	return f.userInfo, f.userErr
}

func TestGitHubStateRoundTrip(t *testing.T) {
	p := githubAuthorizeParams{
		ClientID:            "client-1",
		RedirectURI:         "http://localhost:19487/callback",
		ResponseType:        "code",
		Scope:               "openid profile email",
		ClientState:         "client-state-xyz",
		CodeChallenge:       "abc",
		CodeChallengeMethod: "S256",
	}
	got, ok := decodeGitHubState(encodeGitHubState(p))
	assert.True(t, ok)
	assert.Equal(t, p, *got)

	// invalid base64 / bad json / missing required fields
	_, ok = decodeGitHubState("!!!not-base64!!!")
	assert.False(t, ok)
	_, ok = decodeGitHubState("aGVsbG8=") // "hello" -> json unmarshal fails
	assert.False(t, ok)
	_, ok = decodeGitHubState(encodeGitHubState(githubAuthorizeParams{ClientID: "c"}))
	assert.False(t, ok)
}

func TestServer_handleOAuthAuthorize_GitHubGate(t *testing.T) {
	gin.SetMode(gin.TestMode)

	mockAuth := &mockAuthService{
		githubGateActive:    true,
		githubAllowedLogins: []string{"onewesong"},
	}
	server := &Server{
		auth:   &gatedAuthService{mockAuthService: mockAuth, gh: &fakeGitHubOAuth{}},
		logger: zap.NewNop(),
	}

	t.Run("GET /authorize redirects to GitHub with encoded state", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/authorize?client_id=c1&redirect_uri=http://localhost:19487/callback&response_type=code&state=xyz", nil)

		server.handleOAuthAuthorize(c)

		assert.Equal(t, http.StatusFound, w.Code)
		loc := w.Header().Get("Location")
		assert.Contains(t, loc, "github.com/login/oauth/authorize")
		assert.NotEmpty(t, loc)
	})

	t.Run("GET /authorize with missing params returns 400", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/authorize?client_id=c1", nil)

		server.handleOAuthAuthorize(c)

		assert.Equal(t, http.StatusBadRequest, w.Code)
	})

	t.Run("POST /authorize rejected in gated mode", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/authorize?client_id=c1&redirect_uri=http://localhost:19487/callback&response_type=code", nil)

		server.handleOAuthAuthorize(c)

		assert.Equal(t, http.StatusBadRequest, w.Code)
	})
}

func TestServer_handleGitHubAuthorizeCallback(t *testing.T) {
	gin.SetMode(gin.TestMode)

	newServer := func(user *auth.ExternalUserInfo, userErr error) *Server {
		mockAuth := &mockAuthService{
			githubGateActive:    true,
			githubAllowedLogins: []string{"onewesong"},
		}
		return &Server{
			auth: &gatedAuthService{mockAuthService: mockAuth, gh: &fakeGitHubOAuth{
				tokenResp: &auth.ExternalTokenResponse{AccessToken: "gh-token"},
				userInfo:  user,
				userErr:   userErr,
			}},
			logger: zap.NewNop(),
		}
	}

	state := encodeGitHubState(githubAuthorizeParams{
		ClientID:     "client-1",
		RedirectURI:  "http://localhost:19487/callback",
		ResponseType: "code",
		ClientState:  "client-state-xyz",
	})

	t.Run("allowed user gets code redirect", func(t *testing.T) {
		server := newServer(&auth.ExternalUserInfo{Username: "onewesong", Provider: "github"}, nil)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/authorize/github/callback?code=gh-code&state="+state, nil)

		server.handleGitHubAuthorizeCallback(c)

		assert.Equal(t, http.StatusFound, w.Code)
		loc := w.Header().Get("Location")
		assert.Contains(t, loc, "http://localhost:19487/callback")
		assert.Contains(t, loc, "code=")
		assert.Contains(t, loc, "state=client-state-xyz")
	})

	t.Run("non-allowed user gets 403", func(t *testing.T) {
		server := newServer(&auth.ExternalUserInfo{Username: "someone-else", Provider: "github"}, nil)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/authorize/github/callback?code=gh-code&state="+state, nil)

		server.handleGitHubAuthorizeCallback(c)

		assert.Equal(t, http.StatusForbidden, w.Code)
	})

	t.Run("invalid state gets 400", func(t *testing.T) {
		server := newServer(&auth.ExternalUserInfo{Username: "onewesong", Provider: "github"}, nil)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/authorize/github/callback?code=gh-code&state=bad", nil)

		server.handleGitHubAuthorizeCallback(c)

		assert.Equal(t, http.StatusBadRequest, w.Code)
	})

	t.Run("gate disabled gets 404", func(t *testing.T) {
		server := &Server{auth: &mockAuthService{}, logger: zap.NewNop()}
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/authorize/github/callback?code=gh-code&state="+state, nil)

		server.handleGitHubAuthorizeCallback(c)

		assert.Equal(t, http.StatusNotFound, w.Code)
	})
}

// gatedAuthService wraps mockAuthService to return a GitHub provider.
type gatedAuthService struct {
	*mockAuthService
	gh auth.ExternalOAuth
}

func (g *gatedAuthService) GetGitHubOAuth() auth.ExternalOAuth {
	return g.gh
}
