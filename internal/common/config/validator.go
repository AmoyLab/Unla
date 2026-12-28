package config

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/amoylab/unla/internal/common/cnst"
)

// Location represents a configuration location
type Location struct {
	File string
}

// ValidationError represents a configuration validation error
type ValidationError struct {
	Message   string
	Locations []Location
}

func (e *ValidationError) Error() string {
	var sb strings.Builder
	sb.WriteString(e.Message)
	sb.WriteString("\n\n")
	for _, loc := range e.Locations {
		sb.WriteString("--> ")
		sb.WriteString(loc.File)
		sb.WriteString("\n")
	}
	return sb.String()
}

var bearerTokenHashPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func CanonicalPrefix(prefix string) string {
	if prefix == "" || prefix == "/" {
		return "/"
	}
	prefix = "/" + strings.TrimPrefix(prefix, "/")
	return strings.TrimSuffix(prefix, "/")
}

func validateRouterAuth(cfg *MCPConfig, router RouterConfig) []*ValidationError {
	var errors []*ValidationError
	if router.Auth == nil {
		return errors
	}
	prefix := CanonicalPrefix(router.Prefix)
	if router.Auth.Mode != cnst.AuthModeOAuth2 && router.Auth.Mode != cnst.AuthModeBearer {
		errors = append(errors, &ValidationError{Message: fmt.Sprintf("router %q has unsupported auth mode %q", router.Prefix, router.Auth.Mode), Locations: []Location{{File: cfg.Name}}})
		return errors
	}
	if router.Auth.Mode == cnst.AuthModeOAuth2 {
		if len(router.Auth.Tokens) > 0 {
			errors = append(errors, &ValidationError{Message: fmt.Sprintf("router %q oauth2 auth cannot contain bearer tokens", router.Prefix), Locations: []Location{{File: cfg.Name}}})
		}
		return errors
	}
	if len(router.Auth.Tokens) == 0 {
		errors = append(errors, &ValidationError{Message: fmt.Sprintf("router %q bearer auth requires at least one token", router.Prefix), Locations: []Location{{File: cfg.Name}}})
	}
	seenHashes := make(map[string]bool)
	seenIDs := make(map[string]bool)
	for _, token := range router.Auth.Tokens {
		if token.ID == "" || seenIDs[token.ID] {
			errors = append(errors, &ValidationError{Message: fmt.Sprintf("router %q has duplicate or empty bearer token id", router.Prefix), Locations: []Location{{File: cfg.Name}}})
		}
		seenIDs[token.ID] = true
		if strings.TrimSpace(token.Name) == "" {
			errors = append(errors, &ValidationError{Message: fmt.Sprintf("router %q bearer token name cannot be empty", router.Prefix), Locations: []Location{{File: cfg.Name}}})
		}
		if token.Prefix != prefix {
			errors = append(errors, &ValidationError{Message: fmt.Sprintf("router %q bearer token prefix must equal %q", router.Prefix, prefix), Locations: []Location{{File: cfg.Name}}})
		}
		if !bearerTokenHashPattern.MatchString(token.TokenHash) {
			errors = append(errors, &ValidationError{Message: fmt.Sprintf("router %q bearer token %q has invalid sha256 hash", router.Prefix, token.ID), Locations: []Location{{File: cfg.Name}}})
		}
		if seenHashes[token.TokenHash] {
			errors = append(errors, &ValidationError{Message: fmt.Sprintf("router %q contains duplicate bearer token hash", router.Prefix), Locations: []Location{{File: cfg.Name}}})
		}
		seenHashes[token.TokenHash] = true
		if token.ExpiresAt != nil && !token.ExpiresAt.After(token.CreatedAt) {
			errors = append(errors, &ValidationError{Message: fmt.Sprintf("router %q bearer token %q expiresAt must be later than createdAt", router.Prefix, token.ID), Locations: []Location{{File: cfg.Name}}})
		}
	}
	return errors
}

// validateSingleConfig validates a single MCP configuration and returns validation errors
func validateSingleConfig(cfg *MCPConfig) []*ValidationError {
	var errors []*ValidationError

	// Validate name length
	if len(cfg.Name) > 50 {
		errors = append(errors, &ValidationError{
			Message: "name length exceeds maximum limit of 50 characters",
			Locations: []Location{{
				File: cfg.Name,
			}},
		})
	}

	// Check for duplicate server names within this config
	serverNameMap := make(map[string]bool)
	for _, server := range cfg.Servers {
		if serverNameMap[server.Name] {
			errors = append(errors, &ValidationError{
				Message: fmt.Sprintf("duplicate server name %q found in server configurations", server.Name),
				Locations: []Location{{
					File: cfg.Name,
				}},
			})
		}
		serverNameMap[server.Name] = true
	}

	// Check for duplicate tool names within this config
	toolNameMap := make(map[string]bool)
	for _, tool := range cfg.Tools {
		if toolNameMap[tool.Name] {
			errors = append(errors, &ValidationError{
				Message: fmt.Sprintf("duplicate tool name %q found in tool configurations", tool.Name),
				Locations: []Location{{
					File: cfg.Name,
				}},
			})
		}
		toolNameMap[tool.Name] = true
	}

	// Build server name map for this config
	serverNames := make(map[string]bool)
	for _, server := range cfg.Servers {
		serverNames[server.Name] = true
	}

	// Also add MCP servers to the server name map
	for _, mcpServer := range cfg.McpServers {
		serverNames[mcpServer.Name] = true
	}

	// Check if all referenced servers exist
	for _, router := range cfg.Routers {
		if !serverNames[router.Server] {
			errors = append(errors, &ValidationError{
				Message: fmt.Sprintf("server %q referenced in router configuration does not exist", router.Server),
				Locations: []Location{{
					File: cfg.Name,
				}},
			})
		}
	}

	for _, router := range cfg.Routers {
		errors = append(errors, validateRouterAuth(cfg, router)...)
	}

	// Check if all referenced tools exist in servers
	for _, server := range cfg.Servers {
		for _, toolName := range server.AllowedTools {
			if !toolNameMap[toolName] {
				errors = append(errors, &ValidationError{
					Message: fmt.Sprintf("tool %q referenced in server %q does not exist", toolName, server.Name),
					Locations: []Location{{
						File: cfg.Name,
					}},
				})
			}
		}
	}

	return errors
}

// formatValidationErrors formats a slice of validation errors into a single error
func formatValidationErrors(errors []*ValidationError) error {
	if len(errors) == 0 {
		return nil
	}

	var sb strings.Builder
	for i, err := range errors {
		if i > 0 {
			sb.WriteString("\n\n")
		}
		sb.WriteString(err.Error())
	}
	return fmt.Errorf("%s", sb.String())
}

// ValidateMCPConfig validates a single MCP configuration
func ValidateMCPConfig(cfg *MCPConfig) error {
	errors := validateSingleConfig(cfg)
	return formatValidationErrors(errors)
}

// ValidateMCPConfigs validates a list of MCP configurations
func ValidateMCPConfigs(configs []*MCPConfig) error {
	var errors []*ValidationError

	// Check for duplicate prefixes (global check)
	prefixMap := make(map[string][]Location)
	for _, cfg := range configs {
		for _, router := range cfg.Routers {
			prefix := strings.TrimSuffix(router.Prefix, "/")
			if prefix == "" {
				prefix = "/"
			}
			prefixMap[prefix] = append(prefixMap[prefix], Location{
				File: cfg.Name,
			})
		}
	}

	// Check for duplicate prefixes
	for prefix, locations := range prefixMap {
		if len(locations) > 1 {
			errors = append(errors, &ValidationError{
				Message:   fmt.Sprintf("duplicate prefix %q found in router configurations", prefix),
				Locations: locations,
			})
		}
	}

	// Validate each config individually
	for _, cfg := range configs {
		errors = append(errors, validateSingleConfig(cfg)...)
	}

	return formatValidationErrors(errors)
}

// MergeConfigs merges a new configuration with existing configurations
// It will update the existing config if it exists, or append the new config if it doesn't exist
// If the new config has DeletedAt set, it will remove the config from the list
func MergeConfigs(existingConfigs []*MCPConfig, newConfig *MCPConfig) []*MCPConfig {
	// Create a copy of existing configs
	configs := make([]*MCPConfig, 0, len(existingConfigs))

	// If the new config has DeletedAt set, we need to remove it from the list
	if !newConfig.DeletedAt.IsZero() {
		for _, existingCfg := range existingConfigs {
			if existingCfg.Tenant != newConfig.Tenant || existingCfg.Name != newConfig.Name {
				configs = append(configs, existingCfg)
			}
		}
		return configs
	}

	// Otherwise, handle normal update/append case
	found := false
	for _, existingCfg := range existingConfigs {
		if existingCfg.Tenant == newConfig.Tenant && existingCfg.Name == newConfig.Name {
			configs = append(configs, newConfig)
			found = true
		} else {
			configs = append(configs, existingCfg)
		}
	}
	if !found {
		configs = append(configs, newConfig)
	}

	return configs
}
