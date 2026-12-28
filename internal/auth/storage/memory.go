package storage

import (
	"context"
	"sync"
	"time"

	"github.com/amoylab/unla/internal/common/errorx"
)

// usedRefreshTokenEntry remembers a consumed refresh token so replays can be
// detected and the owning client's token chain revoked.
type usedRefreshTokenEntry struct {
	ClientID  string
	ExpiresAt int64
}

// MemoryStorage implements the Store interface using in-memory storage
type MemoryStorage struct {
	mu sync.RWMutex

	clients            map[string]*Client
	authorizationCodes map[string]*AuthorizationCode
	tokens             map[string]*Token

	// refreshIndex maps active refresh tokens to their token record key.
	refreshIndex map[string]string
	// usedRefreshTokens remembers consumed refresh tokens for replay detection.
	usedRefreshTokens map[string]usedRefreshTokenEntry
}

// NewMemoryStorage creates a new memory storage instance
func NewMemoryStorage() *MemoryStorage {
	return &MemoryStorage{
		clients:            make(map[string]*Client),
		authorizationCodes: make(map[string]*AuthorizationCode),
		tokens:             make(map[string]*Token),
		refreshIndex:       make(map[string]string),
		usedRefreshTokens:  make(map[string]usedRefreshTokenEntry),
	}
}

// GetClient retrieves a client by ID
func (s *MemoryStorage) GetClient(ctx context.Context, clientID string) (*Client, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if client, ok := s.clients[clientID]; ok {
		return client, nil
	}
	return nil, errorx.ErrInvalidClient
}

// CreateClient creates a new client
func (s *MemoryStorage) CreateClient(ctx context.Context, client *Client) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.clients[client.ID]; exists {
		return errorx.ErrClientAlreadyExists
	}

	now := time.Now().Unix()
	client.CreatedAt = now
	client.UpdatedAt = now
	s.clients[client.ID] = client
	return nil
}

// UpdateClient updates an existing client
func (s *MemoryStorage) UpdateClient(ctx context.Context, client *Client) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.clients[client.ID]; !exists {
		return errorx.ErrInvalidClient
	}

	client.UpdatedAt = time.Now().Unix()
	s.clients[client.ID] = client
	return nil
}

// DeleteClient deletes a client
func (s *MemoryStorage) DeleteClient(ctx context.Context, clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.clients[clientID]; !exists {
		return errorx.ErrInvalidClient
	}

	delete(s.clients, clientID)
	return nil
}

// SaveAuthorizationCode saves an authorization code
func (s *MemoryStorage) SaveAuthorizationCode(ctx context.Context, code *AuthorizationCode) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	code.CreatedAt = time.Now().Unix()
	s.authorizationCodes[code.Code] = code
	return nil
}

// GetAuthorizationCode retrieves an authorization code. Redeemed codes stay
// retrievable so callers can detect reuse and revoke the tokens they issued.
func (s *MemoryStorage) GetAuthorizationCode(ctx context.Context, code string) (*AuthorizationCode, error) {
	s.mu.RLock()
	authCode, ok := s.authorizationCodes[code]
	s.mu.RUnlock()

	if !ok {
		return nil, errorx.ErrInvalidGrant
	}

	// Check expiry
	if authCode.ExpiresAt < time.Now().Unix() {
		// Expired - need to delete it, so acquire write lock
		s.mu.Lock()
		// Double-check it still exists and is still expired (TOCTOU protection)
		if ac, exists := s.authorizationCodes[code]; exists && ac.ExpiresAt < time.Now().Unix() {
			delete(s.authorizationCodes, code)
		}
		s.mu.Unlock()
		return nil, errorx.ErrAuthorizationCodeExpired
	}

	return authCode, nil
}

// DeleteAuthorizationCode deletes an authorization code
func (s *MemoryStorage) DeleteAuthorizationCode(ctx context.Context, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.authorizationCodes[code]; !exists {
		return errorx.ErrInvalidGrant
	}

	delete(s.authorizationCodes, code)
	return nil
}

// RedeemAuthorizationCode atomically marks the code redeemed and stores the
// token it issued. A second redemption is rejected.
func (s *MemoryStorage) RedeemAuthorizationCode(_ context.Context, code string, token *Token) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	authCode, exists := s.authorizationCodes[code]
	if !exists {
		return errorx.ErrInvalidGrant
	}
	if authCode.ExpiresAt <= time.Now().Unix() {
		delete(s.authorizationCodes, code)
		return errorx.ErrAuthorizationCodeExpired
	}
	if authCode.Redeemed {
		return errorx.ErrAuthorizationCodeReused
	}
	authCode.Redeemed = true
	token.CreatedAt = time.Now().Unix()
	s.tokens[token.AccessToken] = token
	if token.RefreshToken != "" {
		s.refreshIndex[token.RefreshToken] = token.AccessToken
	}
	return nil
}

// DeleteTokensByAuthorizationCode revokes every token issued from the code.
func (s *MemoryStorage) DeleteTokensByAuthorizationCode(ctx context.Context, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for tokenID, token := range s.tokens {
		if token != nil && token.AuthorizationCode == code {
			s.removeTokenLocked(tokenID, token)
		}
	}
	return nil
}

// SaveToken saves a token
func (s *MemoryStorage) SaveToken(ctx context.Context, token *Token) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	token.CreatedAt = time.Now().Unix()
	s.tokens[token.AccessToken] = token
	if token.RefreshToken != "" {
		s.refreshIndex[token.RefreshToken] = token.AccessToken
	}
	return nil
}

// GetToken retrieves a token
func (s *MemoryStorage) GetToken(ctx context.Context, accessToken string) (*Token, error) {
	s.mu.RLock()
	token, ok := s.tokens[accessToken]
	s.mu.RUnlock()

	if !ok {
		return nil, errorx.ErrInvalidGrant
	}

	// Check expiry
	if token.ExpiresAt < time.Now().Unix() {
		// Expired - need to delete it, so acquire write lock
		s.mu.Lock()
		// Double-check it still exists and is still expired (TOCTOU protection)
		if t, exists := s.tokens[accessToken]; exists && t.ExpiresAt < time.Now().Unix() {
			s.removeTokenLocked(accessToken, t)
		}
		s.mu.Unlock()
		return nil, errorx.ErrTokenExpired
	}

	return token, nil
}

// DeleteToken deletes a token
func (s *MemoryStorage) DeleteToken(ctx context.Context, accessToken string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.tokens[accessToken]; !exists {
		return errorx.ErrInvalidGrant
	}

	s.removeTokenLocked(accessToken, s.tokens[accessToken])
	return nil
}

// DeleteTokensByClientID deletes all tokens for a client
func (s *MemoryStorage) DeleteTokensByClientID(ctx context.Context, clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for tokenID, token := range s.tokens {
		if token.ClientID == clientID {
			s.removeTokenLocked(tokenID, token)
		}
	}
	return nil
}

// RotateRefreshToken atomically consumes an active refresh token and stores
// the successor minted by rotate. Replaying an already-consumed refresh token
// revokes the owning client's whole token chain.
func (s *MemoryStorage) RotateRefreshToken(_ context.Context, oldRefreshToken string, rotate func(old *Token) (*Token, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if oldAccessToken, ok := s.refreshIndex[oldRefreshToken]; ok {
		old, exists := s.tokens[oldAccessToken]
		if !exists || old.ExpiresAt < time.Now().Unix() {
			delete(s.refreshIndex, oldRefreshToken)
			if exists {
				s.removeTokenLocked(oldAccessToken, old)
			}
			return errorx.ErrInvalidGrant
		}
		newToken, err := rotate(old)
		if err != nil {
			return err
		}
		s.removeTokenLocked(oldAccessToken, old)
		s.usedRefreshTokens[oldRefreshToken] = usedRefreshTokenEntry{
			ClientID:  old.ClientID,
			ExpiresAt: old.ExpiresAt,
		}
		newToken.CreatedAt = time.Now().Unix()
		s.tokens[newToken.AccessToken] = newToken
		if newToken.RefreshToken != "" {
			s.refreshIndex[newToken.RefreshToken] = newToken.AccessToken
		}
		return nil
	}

	if entry, ok := s.usedRefreshTokens[oldRefreshToken]; ok {
		// Replay detected: revoke the whole token chain of the owning client.
		for tokenID, token := range s.tokens {
			if token != nil && token.ClientID == entry.ClientID {
				s.removeTokenLocked(tokenID, token)
			}
		}
		return errorx.ErrRefreshTokenReplay
	}

	return errorx.ErrInvalidGrant
}

// removeTokenLocked deletes a token record and its refresh index entries.
// Caller must hold s.mu for writing.
func (s *MemoryStorage) removeTokenLocked(tokenID string, token *Token) {
	delete(s.tokens, tokenID)
	if token != nil && token.RefreshToken != "" && s.refreshIndex[token.RefreshToken] == tokenID {
		delete(s.refreshIndex, token.RefreshToken)
	}
}
