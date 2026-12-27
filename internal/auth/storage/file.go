package storage

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/amoylab/unla/internal/common/errorx"
)

// FileStorage implements the Store interface backed by a JSON file.
// State is held in memory and atomically persisted on every mutation,
// so OAuth clients and tokens survive gateway restarts.
type FileStorage struct {
	path string
	mu   sync.Mutex

	clients            map[string]*Client
	authorizationCodes map[string]*AuthorizationCode
	tokens             map[string]*Token
}

type fileState struct {
	Clients            map[string]*Client            `json:"clients"`
	AuthorizationCodes map[string]*AuthorizationCode `json:"authorization_codes"`
	Tokens             map[string]*Token             `json:"tokens"`
}

// NewFileStorage creates a file-backed storage. An empty or missing file
// simply starts with empty state.
func NewFileStorage(path string) (*FileStorage, error) {
	s := &FileStorage{
		path:               path,
		clients:            make(map[string]*Client),
		authorizationCodes: make(map[string]*AuthorizationCode),
		tokens:             make(map[string]*Token),
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, err
	}
	var state fileState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, err
	}
	if state.Clients != nil {
		s.clients = state.Clients
	}
	if state.AuthorizationCodes != nil {
		s.authorizationCodes = state.AuthorizationCodes
	}
	if state.Tokens != nil {
		s.tokens = state.Tokens
	}
	return s, nil
}

// persist writes the current state to disk atomically. The caller must
// hold s.mu. Expired entries are pruned while saving.
func (s *FileStorage) persist() error {
	now := time.Now().Unix()
	for id, ac := range s.authorizationCodes {
		if ac.ExpiresAt < now {
			delete(s.authorizationCodes, id)
		}
	}
	for id, t := range s.tokens {
		if t.ExpiresAt < now {
			delete(s.tokens, id)
		}
	}
	state := fileState{
		Clients:            s.clients,
		AuthorizationCodes: s.authorizationCodes,
		Tokens:             s.tokens,
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), filepath.Base(s.path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}

// GetClient retrieves a client by ID
func (s *FileStorage) GetClient(ctx context.Context, clientID string) (*Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if client, ok := s.clients[clientID]; ok {
		return client, nil
	}
	return nil, errorx.ErrInvalidClient
}

// CreateClient creates a new client
func (s *FileStorage) CreateClient(ctx context.Context, client *Client) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.clients[client.ID]; exists {
		return errorx.ErrClientAlreadyExists
	}

	now := time.Now().Unix()
	client.CreatedAt = now
	client.UpdatedAt = now
	s.clients[client.ID] = client
	return s.persist()
}

// UpdateClient updates an existing client
func (s *FileStorage) UpdateClient(ctx context.Context, client *Client) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.clients[client.ID]; !exists {
		return errorx.ErrInvalidClient
	}

	client.UpdatedAt = time.Now().Unix()
	s.clients[client.ID] = client
	return s.persist()
}

// DeleteClient deletes a client
func (s *FileStorage) DeleteClient(ctx context.Context, clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.clients[clientID]; !exists {
		return errorx.ErrInvalidClient
	}

	delete(s.clients, clientID)
	return s.persist()
}

// SaveAuthorizationCode saves an authorization code
func (s *FileStorage) SaveAuthorizationCode(ctx context.Context, code *AuthorizationCode) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	code.CreatedAt = time.Now().Unix()
	s.authorizationCodes[code.Code] = code
	return s.persist()
}

// GetAuthorizationCode retrieves an authorization code
func (s *FileStorage) GetAuthorizationCode(ctx context.Context, code string) (*AuthorizationCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	authCode, ok := s.authorizationCodes[code]
	if !ok {
		return nil, errorx.ErrInvalidGrant
	}

	if authCode.ExpiresAt < time.Now().Unix() {
		delete(s.authorizationCodes, code)
		_ = s.persist()
		return nil, errorx.ErrAuthorizationCodeExpired
	}

	return authCode, nil
}

// DeleteAuthorizationCode deletes an authorization code
func (s *FileStorage) DeleteAuthorizationCode(ctx context.Context, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.authorizationCodes[code]; !exists {
		return errorx.ErrInvalidGrant
	}

	delete(s.authorizationCodes, code)
	return s.persist()
}

// SaveToken saves a token
func (s *FileStorage) SaveToken(ctx context.Context, token *Token) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	token.CreatedAt = time.Now().Unix()
	s.tokens[token.AccessToken] = token
	return s.persist()
}

// GetToken retrieves a token
func (s *FileStorage) GetToken(ctx context.Context, accessToken string) (*Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	token, ok := s.tokens[accessToken]
	if !ok {
		return nil, errorx.ErrInvalidGrant
	}

	if token.ExpiresAt < time.Now().Unix() {
		delete(s.tokens, accessToken)
		_ = s.persist()
		return nil, errorx.ErrTokenExpired
	}

	return token, nil
}

// DeleteToken deletes a token
func (s *FileStorage) DeleteToken(ctx context.Context, accessToken string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.tokens[accessToken]; !exists {
		return errorx.ErrInvalidGrant
	}

	delete(s.tokens, accessToken)
	return s.persist()
}

// DeleteTokensByClientID deletes all tokens for a client
func (s *FileStorage) DeleteTokensByClientID(ctx context.Context, clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for tokenID, token := range s.tokens {
		if token.ClientID == clientID {
			delete(s.tokens, tokenID)
		}
	}
	return s.persist()
}
