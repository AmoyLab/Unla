package storage

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"

	"github.com/amoylab/unla/internal/common/errorx"
)

const maxFileClients = 4096

// FileStorage stores OAuth state in a JSON snapshot shared by processes on the same filesystem.
type FileStorage struct {
	path string
}

type fileState struct {
	Clients            map[string]*Client            `json:"clients"`
	AuthorizationCodes map[string]*AuthorizationCode `json:"authorization_codes"`
	Tokens             map[string]*Token             `json:"tokens"`
}

func NewFileStorage(path string) (*FileStorage, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	s := &FileStorage{path: path}
	if _, err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *FileStorage) load() (*fileState, error) {
	var state fileState
	data, err := os.ReadFile(s.path)
	switch {
	case err == nil:
		if err := json.Unmarshal(data, &state); err != nil {
			return nil, err
		}
	case !os.IsNotExist(err):
		return nil, err
	}
	if state.Clients == nil {
		state.Clients = make(map[string]*Client)
	}
	if state.AuthorizationCodes == nil {
		state.AuthorizationCodes = make(map[string]*AuthorizationCode)
	}
	if state.Tokens == nil {
		state.Tokens = make(map[string]*Token)
	}
	return &state, nil
}

func (s *FileStorage) update(ctx context.Context, mutate func(*fileState) error) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}

	// Lock a separate file because replacing the JSON snapshot changes its inode.
	lock := flock.New(s.path + ".lock")
	defer lock.Close()
	locked, err := lock.TryLockContext(ctx, 10*time.Millisecond)
	if err != nil {
		return err
	}
	if !locked {
		return ctx.Err()
	}

	state, err := s.load()
	if err != nil {
		return err
	}
	if err := mutate(state); err != nil {
		return err
	}

	now := time.Now().Unix()
	for id, code := range state.AuthorizationCodes {
		if code == nil || code.ExpiresAt <= now {
			delete(state.AuthorizationCodes, id)
		}
	}
	for id, token := range state.Tokens {
		if token == nil || token.ExpiresAt <= now {
			delete(state.Tokens, id)
		}
	}
	return s.persist(dir, state)
}

func (s *FileStorage) persist(dir string, state *fileState) error {
	tmp, err := os.CreateTemp(dir, filepath.Base(s.path)+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()

	if err := json.NewEncoder(tmp).Encode(state); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}

func (s *FileStorage) GetClient(_ context.Context, clientID string) (*Client, error) {
	state, err := s.load()
	if err != nil {
		return nil, err
	}
	if client := state.Clients[clientID]; client != nil {
		return client, nil
	}
	return nil, errorx.ErrInvalidClient
}

func (s *FileStorage) CreateClient(ctx context.Context, client *Client) error {
	return s.update(ctx, func(state *fileState) error {
		if _, exists := state.Clients[client.ID]; exists {
			return errorx.ErrClientAlreadyExists
		}
		if len(state.Clients) >= maxFileClients {
			return errorx.ErrClientRegistrationLimit
		}
		saved := *client
		saved.CreatedAt = time.Now().Unix()
		saved.UpdatedAt = saved.CreatedAt
		state.Clients[client.ID] = &saved
		return nil
	})
}

func (s *FileStorage) UpdateClient(ctx context.Context, client *Client) error {
	return s.update(ctx, func(state *fileState) error {
		if _, exists := state.Clients[client.ID]; !exists {
			return errorx.ErrInvalidClient
		}
		saved := *client
		saved.UpdatedAt = time.Now().Unix()
		state.Clients[client.ID] = &saved
		return nil
	})
}

func (s *FileStorage) DeleteClient(ctx context.Context, clientID string) error {
	return s.update(ctx, func(state *fileState) error {
		if _, exists := state.Clients[clientID]; !exists {
			return errorx.ErrInvalidClient
		}
		delete(state.Clients, clientID)
		return nil
	})
}

func (s *FileStorage) SaveAuthorizationCode(ctx context.Context, code *AuthorizationCode) error {
	return s.update(ctx, func(state *fileState) error {
		saved := *code
		saved.CreatedAt = time.Now().Unix()
		state.AuthorizationCodes[code.Code] = &saved
		return nil
	})
}

func (s *FileStorage) GetAuthorizationCode(_ context.Context, code string) (*AuthorizationCode, error) {
	state, err := s.load()
	if err != nil {
		return nil, err
	}
	return state.authorizationCode(code)
}

func (s *fileState) authorizationCode(code string) (*AuthorizationCode, error) {
	authCode := s.AuthorizationCodes[code]
	if authCode == nil {
		return nil, errorx.ErrInvalidGrant
	}
	if authCode.ExpiresAt <= time.Now().Unix() {
		return nil, errorx.ErrAuthorizationCodeExpired
	}
	return authCode, nil
}

func (s *FileStorage) DeleteAuthorizationCode(ctx context.Context, code string) error {
	return s.update(ctx, func(state *fileState) error {
		if _, exists := state.AuthorizationCodes[code]; !exists {
			return errorx.ErrInvalidGrant
		}
		delete(state.AuthorizationCodes, code)
		return nil
	})
}

func (s *FileStorage) RedeemAuthorizationCode(ctx context.Context, code string, token *Token) error {
	return s.update(ctx, func(state *fileState) error {
		if _, err := state.authorizationCode(code); err != nil {
			return err
		}
		delete(state.AuthorizationCodes, code)
		state.saveToken(token)
		return nil
	})
}

func (s *FileStorage) SaveToken(ctx context.Context, token *Token) error {
	return s.update(ctx, func(state *fileState) error {
		state.saveToken(token)
		return nil
	})
}

func (s *fileState) saveToken(token *Token) {
	saved := *token
	saved.CreatedAt = time.Now().Unix()
	s.Tokens[token.AccessToken] = &saved
}

func (s *FileStorage) GetToken(_ context.Context, accessToken string) (*Token, error) {
	state, err := s.load()
	if err != nil {
		return nil, err
	}
	token := state.Tokens[accessToken]
	if token == nil {
		return nil, errorx.ErrInvalidGrant
	}
	if token.ExpiresAt <= time.Now().Unix() {
		return nil, errorx.ErrTokenExpired
	}
	return token, nil
}

func (s *FileStorage) DeleteToken(ctx context.Context, accessToken string) error {
	return s.update(ctx, func(state *fileState) error {
		if _, exists := state.Tokens[accessToken]; !exists {
			return errorx.ErrInvalidGrant
		}
		delete(state.Tokens, accessToken)
		return nil
	})
}

func (s *FileStorage) DeleteTokensByClientID(ctx context.Context, clientID string) error {
	return s.update(ctx, func(state *fileState) error {
		for id, token := range state.Tokens {
			if token != nil && token.ClientID == clientID {
				delete(state.Tokens, id)
			}
		}
		return nil
	})
}
