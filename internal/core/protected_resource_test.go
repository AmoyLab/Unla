package core

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func protectedResourceRouter(t *testing.T) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	s := &Server{}
	r := gin.New()
	r.GET("/.well-known/oauth-protected-resource", s.handleOAuthProtectedResourceMetadata)
	r.GET("/.well-known/oauth-protected-resource/*rest", s.handleOAuthProtectedResourceMetadata)
	return r
}

// TestProtectedResourceMetadataBareForm covers the no-suffix discovery form:
// resource falls back to the gateway root derived from the request Host.
func TestProtectedResourceMetadataBareForm(t *testing.T) {
	r := protectedResourceRouter(t)

	req := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Host = "mcp.example.com"
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Header().Get("Content-Type"), "application/json")
	body := w.Body.String()
	assert.Contains(t, body, `"resource":"https://mcp.example.com"`)
	assert.Contains(t, body, `"authorization_servers":["https://mcp.example.com"]`)
	assert.Contains(t, body, `"bearer_methods_supported":["header"]`)
	assert.Contains(t, body, `"scopes_supported":["openid","profile","email"]`)
}

// TestProtectedResourceMetadataPathSuffixForm covers the RFC 9728
// path-suffix form where the resource is the addressed MCP endpoint.
func TestProtectedResourceMetadataPathSuffixForm(t *testing.T) {
	r := protectedResourceRouter(t)

	req := httptest.NewRequest(http.MethodGet,
		"/.well-known/oauth-protected-resource/gateway/xiaomi-speaker/mcp", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Host = "mcp.wanlab.uk"
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(),
		`"resource":"https://mcp.wanlab.uk/gateway/xiaomi-speaker/mcp"`)
}

// TestProtectedResourceMetadataLocalHost ensures no hardcoded public host:
// a plain local request derives http and the request host.
func TestProtectedResourceMetadataLocalHost(t *testing.T) {
	r := protectedResourceRouter(t)

	req := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource", nil)
	req.Host = "127.0.0.1:5235"
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"resource":"http://127.0.0.1:5235"`)
}

// TestProtectedResourceMetadataTrailingSlash tolerates a trailing slash in
// the path-suffix form.
func TestProtectedResourceMetadataTrailingSlash(t *testing.T) {
	r := protectedResourceRouter(t)

	req := httptest.NewRequest(http.MethodGet,
		"/.well-known/oauth-protected-resource/gateway/xiaomi-speaker/mcp/", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Host = "mcp.example.com"
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(),
		`"resource":"https://mcp.example.com/gateway/xiaomi-speaker/mcp"`)
}

// TestBearerChallenge verifies the WWW-Authenticate challenge carries the
// resource_metadata pointer for discovery.
func TestBearerChallenge(t *testing.T) {
	challenge := bearerChallenge("https://mcp.wanlab.uk/.well-known/oauth-protected-resource/gateway/xiaomi-speaker/mcp")
	assert.Contains(t, challenge, `resource_metadata="https://mcp.wanlab.uk/.well-known/oauth-protected-resource/gateway/xiaomi-speaker/mcp"`)
	assert.Contains(t, challenge, `error="invalid_token"`)
}
