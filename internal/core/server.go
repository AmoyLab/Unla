package core

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/amoylab/unla/internal/auth"
	"github.com/amoylab/unla/internal/common/cnst"
	"github.com/amoylab/unla/internal/common/config"
	"github.com/amoylab/unla/internal/core/mcpproxy"
	"github.com/amoylab/unla/internal/core/state"
	"github.com/amoylab/unla/internal/mcp/session"
	"github.com/amoylab/unla/internal/mcp/storage"
	"github.com/amoylab/unla/pkg/mcp"
	apptrace "github.com/amoylab/unla/pkg/trace"

	"github.com/amoylab/unla/pkg/metrics"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// parseHeaderList parses comma-separated header list and returns a slice of trimmed, optionally lowercased headers
func parseHeaderList(headerList string, caseInsensitive bool) []string {
	if headerList == "" {
		return []string{}
	}

	headers := strings.Split(headerList, ",")
	result := make([]string, 0, len(headers))

	for _, header := range headers {
		header = strings.TrimSpace(header)
		if header != "" {
			if caseInsensitive {
				header = strings.ToLower(header)
			}
			result = append(result, header)
		}
	}

	return result
}

type (
	// Server represents the MCP server
	Server struct {
		logger *zap.Logger
		port   int
		router *gin.Engine
		// state contains all the read-only shared state
		state *state.State
		// store is the storage service for MCP configs
		store storage.Store
		// sessions manages all active sessions
		sessions session.Store
		// shutdownCh is used to signal shutdown to all SSE connections
		shutdownCh chan struct{}
		// toolRespHandler is a chain of response handlers
		toolRespHandler    ResponseHandler
		lastUpdateTime     time.Time
		auth               auth.Auth
		forwardConfig      config.ForwardConfig
		traceCapture       apptrace.CaptureConfig
		tracingService     string // OTel service name for tracing
		metrics            *metrics.Metrics
		metricsPath        string
		toolAccess         config.ToolAccessConfig
		internalNetACL     internalNetworkAllowlist
		internalNetEnabled bool

		githubAuthorizations githubAuthorizationStore
		// Serialize approval confirmation so the flow is consumed only after
		// all authorization validation has succeeded, without a double-spend
		// race between concurrent browser submissions.
		githubConfirmMu sync.Mutex
		audit           *auditWriter

		// Pre-parsed header lists for efficient lookup
		ignoreHeaders   []string
		allowHeaders    []string
		caseInsensitive bool
	}
)

// ServerOption allows configuring optional server features without breaking callers.
type ServerOption func(*Server)

// WithTraceCapture sets the trace capture configuration.
func WithTraceCapture(c apptrace.CaptureConfig) ServerOption {
	return func(s *Server) { s.traceCapture = c }
}

// WithForwardConfig sets the forward proxy configuration.
func WithForwardConfig(cfg config.ForwardConfig) ServerOption {
	return func(s *Server) { s.applyForwardConfig(cfg) }
}

// WithToolAccessConfig sets the tool access policy configuration.
func WithToolAccessConfig(cfg config.ToolAccessConfig) ServerOption {
	return func(s *Server) { s.applyToolAccessConfig(cfg) }
}

// WithTracing sets the tracing service name for OpenTelemetry.
func WithTracing(serviceName string) ServerOption {
	return func(s *Server) { s.tracingService = serviceName }
}

// NewServer creates a new MCP server. Required params are explicit; optional
// features are configured via ServerOption (e.g., tracing, forward config).
func NewServer(logger *zap.Logger, port int, store storage.Store, sessionStore session.Store, a auth.Auth, opts ...ServerOption) (*Server, error) {
	s := &Server{
		logger:          logger,
		port:            port,
		router:          gin.New(),
		state:           state.NewState(),
		store:           store,
		sessions:        sessionStore,
		shutdownCh:      make(chan struct{}),
		toolRespHandler: CreateResponseHandlerChain(),
		auth:            a,
		audit:           newAuditWriter(),
	}

	// Apply options
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}

	s.router.Use(gin.LoggerWithConfig(gin.LoggerConfig{
		SkipPaths: []string{auth.GitHubGatewayCallbackPath, githubConfirmPath},
	}))

	// Load HTML templates
	s.router.LoadHTMLGlob("assets/templates/*")

	// Register OTel middleware BEFORE logger middleware
	// so that trace context is available when logger middleware runs
	if s.tracingService != "" {
		s.EnableTracing(s.tracingService)
	}

	s.router.Use(s.loggerMiddleware())
	s.router.Use(s.recoveryMiddleware())
	s.router.Static("/static", "assets/static")
	return s, nil
}

// getLogger retrieves the context-aware logger from Gin context, falls back to server logger
func (s *Server) getLogger(c *gin.Context) *zap.Logger {
	if logger, exists := c.Get("logger"); exists {
		if zapLogger, ok := logger.(*zap.Logger); ok {
			return zapLogger
		}
	}
	return s.logger
}

// applyForwardConfig sets forward config and recomputes derived fields.
func (s *Server) applyForwardConfig(cfg config.ForwardConfig) {
	s.forwardConfig = cfg
	s.caseInsensitive = cfg.Header.CaseInsensitive
	if cfg.Enabled {
		s.ignoreHeaders = parseHeaderList(cfg.Header.IgnoreHeaders, cfg.Header.CaseInsensitive)
		s.allowHeaders = parseHeaderList(cfg.Header.AllowHeaders, cfg.Header.CaseInsensitive)
	} else {
		s.ignoreHeaders = nil
		s.allowHeaders = nil
	}
}

// applyToolAccessConfig sets tool access config and parses internal allowlists.
func (s *Server) applyToolAccessConfig(cfg config.ToolAccessConfig) {
	s.toolAccess = cfg
	s.internalNetEnabled = cfg.InternalNetwork.Enabled == nil || *cfg.InternalNetwork.Enabled
	allowlist, invalid := parseInternalNetworkAllowlist(cfg.InternalNetwork.Allowlist)
	if len(invalid) > 0 {
		s.logger.Warn("invalid internal network allowlist entries",
			zap.Strings("entries", invalid))
	}
	s.internalNetACL = allowlist
}

// RegisterRoutes registers routes with the given router for MCP servers
func (s *Server) RegisterRoutes(ctx context.Context) error {
	s.router.GET("/health_check", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"status":  "ok",
			"message": "Health check passed.",
		})
	})

	// Only register OAuth routes if OAuth2 is configured
	if s.auth.IsOAuth2Enabled() {
		// Create OAuth group with optional CORS middleware
		oauthGroup := s.router.Group("")
		if cors := s.auth.GetOAuth2CORS(); cors != nil {
			oauthCorsMiddleware := s.corsMiddleware(cors)
			s.router.OPTIONS("/*path", oauthCorsMiddleware)
			oauthGroup.Use(oauthCorsMiddleware)
		}

		// Register OAuth routes
		oauthGroup.GET("/.well-known/oauth-authorization-server", s.handleOAuthServerMetadata)
		// RFC 9728 protected resource metadata discovery (bare + path-suffix forms)
		oauthGroup.GET("/.well-known/oauth-protected-resource", s.handleOAuthProtectedResourceMetadata)
		oauthGroup.GET("/.well-known/oauth-protected-resource/*rest", s.handleOAuthProtectedResourceMetadata)
		oauthGroup.GET("/authorize", s.handleOAuthAuthorize)
		oauthGroup.POST("/authorize", s.handleOAuthAuthorize)
		oauthGroup.GET(auth.GitHubGatewayCallbackPath, s.handleGitHubAuthorizeCallback)
		oauthGroup.POST(githubConfirmPath, s.handleGitHubAuthorizeConfirm)
		oauthGroup.POST("/token", s.handleOAuthToken)
		oauthGroup.POST("/register", s.handleOAuthRegister)
		oauthGroup.POST("/revoke", s.handleOAuthRevoke)
	}

	newState, err := s.updateConfigs(ctx)
	if err != nil {
		s.logger.Error("invalid configuration during route registration",
			zap.Error(err))
		return fmt.Errorf("invalid configuration: %w", err)
	}

	if newState == nil {
		return nil
	}

	// Atomically replace the state
	s.state = newState

	// Register all routes under root path
	s.logger.Debug("registering root handler")
	s.router.NoRoute(s.handleRoot)

	return nil
}

// handleRoot handles all unmatched routes
func (s *Server) handleRoot(c *gin.Context) {
	// Get the path
	path := c.Request.URL.Path
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) < 2 {
		s.logger.Debug("invalid path format",
			zap.String("path", path),
			zap.String("remote_addr", c.Request.RemoteAddr))
		s.sendProtocolError(c, nil, "Invalid path", http.StatusBadRequest, mcp.ErrorCodeInvalidRequest)
		return
	}
	endpoint := parts[len(parts)-1]
	prefix := "/" + strings.Join(parts[:len(parts)-1], "/")

	s.logger.Debug("routing request",
		zap.String("path", path),
		zap.String("prefix", prefix),
		zap.String("endpoint", endpoint),
		zap.String("remote_addr", c.Request.RemoteAddr))

	// Check auth configuration. Unknown modes fail closed rather than silently disabling auth.
	canonicalPrefix := s.state.ResolvePrefix(prefix)
	authCfg := s.state.GetAuth(prefix)
	if authCfg != nil {
		valid := false
		reason := ""
		tokenID := ""
		switch authCfg.Mode {
		case cnst.AuthModeOAuth2:
			token, ok := bearerTokenFromRequest(c.Request)
			valid = ok && s.isValidAccessToken(c.Request, prefix)
			if !ok {
				reason = "missing_token"
			} else if !valid {
				reason = "oauth_invalid"
				tokenID = tokenFingerprint(token)
			}
			if !valid {
				c.Header("WWW-Authenticate", bearerChallenge(requestBaseURL(c.Request)+"/.well-known/oauth-protected-resource"+path))
			}
		case cnst.AuthModeBearer:
			token, ok := bearerTokenFromRequest(c.Request)
			if !ok {
				reason = "missing_token"
			} else {
				tokenID, valid = validateStaticBearerToken(c.Request, authCfg, canonicalPrefix, time.Now())
				if !valid {
					reason = "unknown_token"
					tokenID = tokenFingerprint(token)
				}
			}
			if !valid {
				c.Header("WWW-Authenticate", staticBearerChallenge())
			}
		default:
			reason = "unsupported_mode"
			s.logger.Error("unsupported router auth mode", zap.String("prefix", prefix), zap.String("mode", string(authCfg.Mode)))
			c.Header("WWW-Authenticate", staticBearerChallenge())
		}
		ip, country, source, ua := requestAuditMeta(c.Request)
		result := "failure"
		event := "auth.failure"
		if valid {
			result = "success"
			event = "auth.success"
			reason = ""
		}
		s.audit.write(auditEvent{TS: time.Now().UTC(), Event: event, Result: result, Reason: reason, TokenID: tokenID, Prefix: canonicalPrefix, Method: c.Request.Method, Path: path, IP: ip, Country: country, UserAgent: ua, Source: source})
		if !valid {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_token", "error_description": "Missing or invalid access token"})
			return
		}
	}

	// Dynamically set CORS
	if cors := s.state.GetCORS(prefix); cors != nil {
		s.logger.Debug("applying CORS middleware",
			zap.String("prefix", prefix))
		s.corsMiddleware(cors)(c)
		if c.IsAborted() {
			s.logger.Debug("request aborted by CORS middleware",
				zap.String("prefix", prefix),
				zap.String("remote_addr", c.Request.RemoteAddr))
			return
		}
	}

	protoType := s.state.GetProtoType(prefix)
	if protoType == "" {
		s.logger.Warn("invalid prefix",
			zap.String("prefix", prefix),
			zap.String("remote_addr", c.Request.RemoteAddr))
		s.sendProtocolError(c, nil, "Invalid prefix", http.StatusNotFound, mcp.ErrorCodeInvalidRequest)
		return
	}

	c.Status(http.StatusOK)
	switch endpoint {
	case "sse":
		s.logger.Debug("handling SSE endpoint",
			zap.String("prefix", prefix))
		s.handleSSE(c)
	case "message":
		s.logger.Debug("handling message endpoint",
			zap.String("prefix", prefix))
		s.handleMessage(c)
	case "mcp":
		s.logger.Debug("handling MCP endpoint",
			zap.String("prefix", prefix))
		s.handleMCP(c)
	default:
		s.logger.Warn("invalid endpoint",
			zap.String("endpoint", endpoint),
			zap.String("prefix", prefix),
			zap.String("remote_addr", c.Request.RemoteAddr))
		s.sendProtocolError(c, nil, "Invalid endpoint", http.StatusNotFound, mcp.ErrorCodeInvalidRequest)
	}
}

func (s *Server) Start() {
	go func() {
		if err := s.router.Run(fmt.Sprintf(":%d", s.port)); err != nil {
			s.logger.Error("failed to start server", zap.Error(err))
		}
	}()
}

// Shutdown gracefully shuts down the server
func (s *Server) Shutdown(_ context.Context) error {
	s.logger.Info("shutting down server")
	close(s.shutdownCh)

	var wg sync.WaitGroup
	for prefix, transport := range s.state.GetTransports() {
		if transport.IsRunning() {
			wg.Add(1)
			go func(p string, t mcpproxy.Transport) {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if err := t.Stop(ctx); err != nil {
					if err.Error() == "signal: interrupt" {
						s.logger.Info("transport stopped", zap.String("prefix", p))
						return
					}
					s.logger.Error("failed to stop transport",
						zap.String("prefix", p),
						zap.Error(err))
				}
			}(prefix, transport)
		}
	}
	wg.Wait()

	return nil
}

func (s *Server) updateConfigs(ctx context.Context) (*state.State, error) {
	s.logger.Info("Updating MCP configuration")
	var (
		cfgs []*config.MCPConfig
		err  error
		now  = time.Now()
	)

	if s.lastUpdateTime.IsZero() {
		cfgs, err = s.store.List(ctx)
		if err != nil {
			s.logger.Error("Failed to load MCP configurations",
				zap.Error(err))
			return nil, err
		}
		s.logger.Info("loading all MCP configurations",
			zap.Int("count", len(cfgs)))
	} else {
		updatedCfgs, err := s.store.ListUpdated(ctx, s.lastUpdateTime)
		if err != nil {
			s.logger.Error("Failed to load MCP configurations",
				zap.Error(err))
			return nil, err
		}
		if len(updatedCfgs) == 0 {
			s.logger.Info("no updated MCP configurations found, skipping update")
			return s.state, nil
		}
		s.logger.Info("getting updated MCP configurations",
			zap.Int("count", len(updatedCfgs)))
		cfgs = s.state.GetRawConfigs()
		for _, cfg := range updatedCfgs {
			cfgs = config.MergeConfigs(cfgs, cfg)
		}
		s.logger.Info("merging updated MCP configurations",
			zap.Int("total_old", len(s.state.GetRawConfigs())),
			zap.Int("total_new", len(cfgs)))
	}

	// Validate configurations before merging
	err = config.ValidateMCPConfigs(cfgs)
	if err != nil {
		var validationErr *config.ValidationError
		if errors.As(err, &validationErr) {
			s.logger.Error("Configuration validation failed",
				zap.String("error", validationErr.Error()))
		} else {
			s.logger.Error("failed to validate configurations",
				zap.Error(err))
		}
		return nil, err
	}

	s.logger.Info("initializing server state")
	newState, err := state.BuildStateFromConfig(ctx, cfgs, s.state, s.logger)
	if err != nil {
		s.logger.Error("failed to initialize server state",
			zap.Error(err))
		return nil, err
	}

	s.logger.Info("server configuration loaded",
		zap.Int("server_count", newState.GetServerCount()),
		zap.Int("tool_count", newState.GetToolCount()),
		zap.Int("router_count", newState.GetRouterCount()))

	s.lastUpdateTime = now
	return newState, nil
}

func (s *Server) ReloadConfigs(ctx context.Context) {
	s.logger.Info("Reloading MCP configuration")

	newState, err := s.updateConfigs(ctx)
	if err != nil {
		s.logger.Error("failed to reload configuration",
			zap.Error(err))
		return
	}
	if newState == nil {
		return
	}
	// Atomically replace the state
	s.state = newState

	s.logger.Info("Configuration reloaded successfully")
}

func (s *Server) UpdateConfig(ctx context.Context, cfg *config.MCPConfig) {
	s.logger.Info("Updating MCP configuration", zap.String("name", cfg.Name))

	// Validate the new configuration
	if err := config.ValidateMCPConfig(cfg); err != nil {
		var validationErr *config.ValidationError
		if errors.As(err, &validationErr) {
			s.logger.Error("Configuration validation failed",
				zap.String("error", validationErr.Error()))
		} else {
			s.logger.Error("failed to validate configuration",
				zap.Error(err))
		}
		return
	}

	// Get current state
	currentState := s.state
	if currentState == nil {
		s.logger.Warn("current state is nil, triggering reload")
		s.ReloadConfigs(ctx)
		return
	}

	// Merge the new configuration with existing configs
	cfgs := config.MergeConfigs(currentState.GetRawConfigs(), cfg)

	// Build new state from updated configs
	updatedState, err := state.BuildStateFromConfig(ctx, cfgs, currentState, s.logger)
	if err != nil {
		s.logger.Error("failed to build state from updated configs",
			zap.Error(err))
		return
	}

	// Log the changes
	s.logger.Info("Configuration updated",
		zap.Int("server_count", updatedState.GetServerCount()),
		zap.Int("tool_count", updatedState.GetToolCount()),
		zap.Int("router_count", updatedState.GetRouterCount()))

	// Atomically replace the state
	s.state = updatedState
}
