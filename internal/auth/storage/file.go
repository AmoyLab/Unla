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

// UsedRefreshToken remembers a consumed refresh token so replays can be
// detected and the owning client's token chain revoked.
type UsedRefreshToken struct {
	ClientID  string `json:"client_id"`
	ExpiresAt int64  `json:"expires_at"`
}

type fileState struct {
	Clients            map[string]*Client            `json:"clients"`
	AuthorizationCodes map[string]*AuthorizationCode `json:"authorization_codes"`
	Tokens             map[string]*Token             `json:"tokens"`
	// RefreshIndex maps active refresh tokens to their token record key.
	RefreshIndex map[string]string `json:"refresh_index,omitempty"`
	// UsedRefreshTokens remembers consumed refresh tokens for replay detection.
	UsedRefreshTokens map[string]*UsedRefreshToken `json:"used_refresh_tokens,omitempty"`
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
	if state.RefreshIndex == nil {
		state.RefreshIndex = make(map[string]string)
	}
	if state.UsedRefreshTokens == nil {
		state.UsedRefreshTokens = make(map[string]*UsedRefreshToken)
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
			state.removeToken(id, token)
		}
	}
	for id, used := range state.UsedRefreshTokens {
		if used == nil || used.ExpiresAt <= now {
			delete(state.UsedRefreshTokens, id)
		}
	}
	// Drop refresh index entries whose token record vanished.
	for rt, at := range state.RefreshIndex {
		if _, ok := state.Tokens[at]; !ok {
			delete(state.RefreshIndex, rt)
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

// RedeemAuthorizationCode atomically marks the code redeemed and stores the
// token it issued. A second redemption is rejected. Codes stay retrievable
// after redemption so reuse can be detected and the tokens they issued revoked.
func (s *FileStorage) RedeemAuthorizationCode(ctx context.Context, code string, token *Token) error {
	return s.update(ctx, func(state *fileState) error {
		authCode, err := state.authorizationCode(code)
		if err != nil {
			return err
		}
		if authCode.Redeemed {
			return errorx.ErrAuthorizationCodeReused
		}
		authCode.Redeemed = true
		state.saveToken(token)
		return nil
	})
}

// DeleteTokensByAuthorizationCode revokes every token issued from the code.
func (s *FileStorage) DeleteTokensByAuthorizationCode(ctx context.Context, code string) error {
	return s.update(ctx, func(state *fileState) error {
		for id, token := range state.Tokens {
			if token != nil && token.AuthorizationCode == code {
				state.removeToken(id, token)
			}
		}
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
	if token.RefreshToken != "" {
		s.RefreshIndex[token.RefreshToken] = token.AccessToken
	}
}

// removeToken deletes a token record and its refresh index entries.
func (s *fileState) removeToken(tokenID string, token *Token) {
	delete(s.Tokens, tokenID)
	if token != nil && token.RefreshToken != "" && s.RefreshIndex[token.RefreshToken] == tokenID {
		delete(s.RefreshIndex, token.RefreshToken)
	}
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
				state.removeToken(id, token)
			}
		}
		return nil
	})
}

// RotateRefreshToken atomically consumes an active refresh token and stores
// the successor minted by rotate. Replaying an already-consumed refresh token
// revokes the owning client's whole token chain.
func (s *FileStorage) RotateRefreshToken(ctx context.Context, oldRefreshToken string, rotate func(old *Token) (*Token, error)) error {
	// Replay detection runs in its own committed update so the chain
	// revocation persists even though the call reports an error (update
	// only persists successful mutations).
	replayed := false
	if err := s.update(ctx, func(state *fileState) error {
		entry, ok := state.UsedRefreshTokens[oldRefreshToken]
		if !ok {
			return nil
		}
		for id, token := range state.Tokens {
			if token != nil && token.ClientID == entry.ClientID {
				state.removeToken(id, token)
			}
		}
		replayed = true
		return nil // commit the revocation first
	}); err != nil {
		return err
	}
	if replayed {
		return errorx.ErrRefreshTokenReplay
	}

	return s.update(ctx, func(state *fileState) error {
		if oldAccessToken, ok := state.RefreshIndex[oldRefreshToken]; ok {
			old, exists := state.Tokens[oldAccessToken]
			if !exists || old.ExpiresAt < time.Now().Unix() {
				state.removeToken(oldAccessToken, old)
				delete(state.RefreshIndex, oldRefreshToken)
				return errorx.ErrInvalidGrant
			}
			newToken, err := rotate(old)
			if err != nil {
				return err
			}
			state.removeToken(oldAccessToken, old)
			state.UsedRefreshTokens[oldRefreshToken] = &UsedRefreshToken{
				ClientID:  old.ClientID,
				ExpiresAt: old.ExpiresAt,
			}
			state.saveToken(newToken)
			return nil
		}

		return errorx.ErrInvalidGrant
	})
}
