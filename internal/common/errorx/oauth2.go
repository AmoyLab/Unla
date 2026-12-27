package errorx

import (
	"encoding/json"
	"errors"
	"net/http"
)

type OAuth2Error struct {
	ErrorType        string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
	ErrorURI         string `json:"error_uri,omitempty"`
	ErrorCode        string `json:"error_code,omitempty"`
	HTTPStatus       int    `json:"-"`
}

func (e *OAuth2Error) Error() string {
	out, _ := json.Marshal(e)
	return string(out)
}

// NewOAuth2Error creates a typed OAuth error with a diagnostic description.
// Callers should use stable error codes/descriptions and never include secrets
// or raw credential values in the description.
func NewOAuth2Error(errorType, code, description string, status int) *OAuth2Error {
	return &OAuth2Error{ErrorType: errorType, ErrorCode: code, ErrorDescription: description, HTTPStatus: status}
}

var (
	ErrInvalidRequest = &OAuth2Error{
		ErrorType:  "invalid_request",
		HTTPStatus: http.StatusBadRequest,
	}

	ErrMissingAuthorizationParameter  = NewOAuth2Error("invalid_request", "missing_authorization_parameter", "one or more required authorization parameters are missing", http.StatusBadRequest)
	ErrMissingCodeChallenge           = NewOAuth2Error("invalid_request", "missing_code_challenge", "public clients must provide code_challenge", http.StatusBadRequest)
	ErrUnsupportedCodeChallengeMethod = NewOAuth2Error("invalid_request", "unsupported_code_challenge_method", "only S256 code_challenge_method is supported", http.StatusBadRequest)
	ErrAuthorizationFlowExpired       = NewOAuth2Error("invalid_request", "flow_expired", "authorization flow expired or is no longer valid", http.StatusBadRequest)
	ErrBrowserCookieMissing           = NewOAuth2Error("invalid_request", "browser_cookie_missing", "authorization browser cookie is missing", http.StatusBadRequest)
	ErrBrowserCookieMismatch          = NewOAuth2Error("invalid_request", "browser_cookie_mismatch", "authorization browser cookie does not match the flow", http.StatusBadRequest)
	ErrGitHubExchangeFailed           = NewOAuth2Error("invalid_grant", "github_exchange_failed", "GitHub authorization code exchange failed", http.StatusBadRequest)
	ErrGitHubUserInfoFailed           = NewOAuth2Error("invalid_request", "github_userinfo_failed", "GitHub user information lookup failed", http.StatusBadRequest)
	ErrGitHubLoginNotAllowed          = NewOAuth2Error("access_denied", "github_login_not_allowed", "GitHub account is not allowed to authorize this gateway", http.StatusForbidden)

	ErrInvalidClient = &OAuth2Error{
		ErrorType:  "invalid_client",
		HTTPStatus: http.StatusUnauthorized,
	}

	ErrInvalidGrant = &OAuth2Error{
		ErrorType:  "invalid_grant",
		HTTPStatus: http.StatusBadRequest,
	}

	ErrUnauthorizedClient = &OAuth2Error{
		ErrorType:  "unauthorized_client",
		HTTPStatus: http.StatusBadRequest,
	}

	ErrUnsupportedGrantType = &OAuth2Error{
		ErrorType:  "unsupported_grant_type",
		HTTPStatus: http.StatusBadRequest,
	}

	ErrInvalidScope = &OAuth2Error{
		ErrorType:  "invalid_scope",
		HTTPStatus: http.StatusBadRequest,
	}

	ErrInvalidRedirectURI = &OAuth2Error{
		ErrorType:  "invalid_request",
		ErrorCode:  "invalid_redirect_uri",
		HTTPStatus: http.StatusBadRequest,
	}

	ErrClientAlreadyExists = &OAuth2Error{
		ErrorType:  "invalid_request",
		ErrorCode:  "client_already_exists",
		HTTPStatus: http.StatusBadRequest,
	}

	ErrClientRegistrationLimit = &OAuth2Error{
		ErrorType:  "temporarily_unavailable",
		ErrorCode:  "client_registration_limit",
		HTTPStatus: http.StatusServiceUnavailable,
	}

	ErrAuthorizationCodeExpired = &OAuth2Error{
		ErrorType:  "invalid_grant",
		ErrorCode:  "code_expired",
		HTTPStatus: http.StatusBadRequest,
	}

	ErrAuthorizationCodeNotFound = &OAuth2Error{
		ErrorType:  "invalid_grant",
		ErrorCode:  "invalid_code",
		HTTPStatus: http.StatusBadRequest,
	}

	ErrTokenExpired = &OAuth2Error{
		ErrorType:  "invalid_token",
		ErrorCode:  "token_expired",
		HTTPStatus: http.StatusBadRequest,
	}

	ErrTokenNotFound = &OAuth2Error{
		ErrorType:  "invalid_token",
		ErrorCode:  "invalid_token",
		HTTPStatus: http.StatusBadRequest,
	}

	ErrRefreshTokenReplay = &OAuth2Error{
		ErrorType:        "invalid_grant",
		ErrorCode:        "refresh_token_replay",
		ErrorDescription: "refresh token was already used; token chain revoked",
		HTTPStatus:       http.StatusBadRequest,
	}

	ErrAuthorizationCodeReused = &OAuth2Error{
		ErrorType:  "invalid_grant",
		ErrorCode:  "code_reused",
		HTTPStatus: http.StatusBadRequest,
	}

	ErrOAuth2NotEnabled = &OAuth2Error{
		ErrorType:  "invalid_request",
		ErrorCode:  "oauth2_not_enabled",
		HTTPStatus: http.StatusBadRequest,
	}
)

// ConvertToOAuth2Error converts any error to OAuth2Error
// If the error is already OAuth2Error, return it directly
// Otherwise, wrap it as an unknown error with the original error message
func ConvertToOAuth2Error(err error) *OAuth2Error {
	var oauthErr *OAuth2Error
	if errors.As(err, &oauthErr) {
		return oauthErr
	}

	return &OAuth2Error{
		ErrorType:        "unknown_error",
		ErrorDescription: err.Error(),
		HTTPStatus:       http.StatusInternalServerError,
	}
}
