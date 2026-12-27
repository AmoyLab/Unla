package storage

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amoylab/unla/internal/common/errorx"
)

func newTestFileStorage(t *testing.T) (*FileStorage, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "oauth2", "store.json")
	s, err := NewFileStorage(path)
	require.NoError(t, err)
	return s, path
}

func TestFileStorageCreateAndGetClient(t *testing.T) {
	s, path := newTestFileStorage(t)
	ctx := context.Background()

	client := &Client{ID: "c1", Secret: "s1", RedirectURIs: []string{"http://localhost/cb"}}
	require.NoError(t, s.CreateClient(ctx, client))

	// persisted to disk?
	_, err := os.Stat(path)
	require.NoError(t, err)

	// reload from disk in a fresh instance
	s2, err := NewFileStorage(path)
	require.NoError(t, err)
	got, err := s2.GetClient(ctx, "c1")
	require.NoError(t, err)
	assert.Equal(t, "s1", got.Secret)
	assert.NotZero(t, got.CreatedAt)
}

func TestFileStorageDuplicateClient(t *testing.T) {
	s, _ := newTestFileStorage(t)
	ctx := context.Background()
	require.NoError(t, s.CreateClient(ctx, &Client{ID: "c1"}))
	err := s.CreateClient(ctx, &Client{ID: "c1"})
	assert.ErrorIs(t, err, errorx.ErrClientAlreadyExists)
}

func TestFileStorageUpdateDeleteClient(t *testing.T) {
	s, path := newTestFileStorage(t)
	ctx := context.Background()
	require.NoError(t, s.CreateClient(ctx, &Client{ID: "c1", Secret: "old"}))

	client, err := s.GetClient(ctx, "c1")
	require.NoError(t, err)
	client.Secret = "new"
	require.NoError(t, s.UpdateClient(ctx, client))

	s2, err := NewFileStorage(path)
	require.NoError(t, err)
	got, err := s2.GetClient(ctx, "c1")
	require.NoError(t, err)
	assert.Equal(t, "new", got.Secret)

	require.NoError(t, s2.DeleteClient(ctx, "c1"))
	reloaded, err := NewFileStorage(path)
	require.NoError(t, err)
	_, err = reloaded.GetClient(ctx, "c1")
	assert.ErrorIs(t, err, errorx.ErrInvalidClient)
}

func TestFileStorageAuthorizationCodes(t *testing.T) {
	s, path := newTestFileStorage(t)
	ctx := context.Background()

	code := &AuthorizationCode{Code: "ac1", ClientID: "c1", ExpiresAt: time.Now().Add(time.Hour).Unix()}
	require.NoError(t, s.SaveAuthorizationCode(ctx, code))
	got, err := s.GetAuthorizationCode(ctx, "ac1")
	require.NoError(t, err)
	assert.Equal(t, "ac1", got.Code)
	require.NoError(t, s.DeleteAuthorizationCode(ctx, "ac1"))
	reloaded, err := NewFileStorage(path)
	require.NoError(t, err)
	_, err = reloaded.GetAuthorizationCode(ctx, "ac1")
	assert.ErrorIs(t, err, errorx.ErrInvalidGrant)

	// expired code is pruned at save time, so it reads back as missing
	exp := &AuthorizationCode{Code: "ac2", ClientID: "c1", ExpiresAt: time.Now().Add(-time.Hour).Unix()}
	require.NoError(t, s.SaveAuthorizationCode(ctx, exp))
	reloaded, err = NewFileStorage(path)
	require.NoError(t, err)
	_, err = reloaded.GetAuthorizationCode(ctx, "ac2")
	assert.ErrorIs(t, err, errorx.ErrInvalidGrant)
}

func TestFileStorageTokensSurviveRestart(t *testing.T) {
	s, path := newTestFileStorage(t)
	ctx := context.Background()

	tok := &Token{AccessToken: "at1", ClientID: "c1", ExpiresAt: time.Now().Add(time.Hour).Unix()}
	require.NoError(t, s.SaveToken(ctx, tok))

	s2, err := NewFileStorage(path)
	require.NoError(t, err)
	got, err := s2.GetToken(ctx, "at1")
	require.NoError(t, err)
	assert.Equal(t, "c1", got.ClientID)

	// expired token is pruned at save time
	exp := &Token{AccessToken: "at2", ClientID: "c1", ExpiresAt: time.Now().Add(-time.Hour).Unix()}
	require.NoError(t, s.SaveToken(ctx, exp))
	_, err = s2.GetToken(ctx, "at2")
	assert.ErrorIs(t, err, errorx.ErrInvalidGrant)

	require.NoError(t, s.DeleteTokensByClientID(ctx, "c1"))
	reloaded, err := NewFileStorage(path)
	require.NoError(t, err)
	_, err = reloaded.GetToken(ctx, "at1")
	assert.ErrorIs(t, err, errorx.ErrInvalidGrant)
}

func TestFileStoragePrunesExpiredOnPersist(t *testing.T) {
	s, path := newTestFileStorage(t)
	ctx := context.Background()

	state := fileState{
		Tokens: map[string]*Token{
			"expired": {AccessToken: "expired", ClientID: "c1", ExpiresAt: time.Now().Add(-time.Minute).Unix()},
		},
	}
	dir := filepath.Dir(path)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	data, err := json.Marshal(state)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0o600))

	// A new mutation prunes a token already present in the persisted snapshot.
	fresh := &Token{AccessToken: "fresh", ClientID: "c1", ExpiresAt: time.Now().Add(time.Hour).Unix()}
	require.NoError(t, s.SaveToken(ctx, fresh))

	s2, err := NewFileStorage(path)
	require.NoError(t, err)
	_, err = s2.GetToken(ctx, "expired")
	assert.ErrorIs(t, err, errorx.ErrInvalidGrant)
	got, err := s2.GetToken(ctx, "fresh")
	require.NoError(t, err)
	assert.Equal(t, "fresh", got.AccessToken)
}

func TestFileStorageFailedWriteDoesNotCommitClient(t *testing.T) {
	s, path := newTestFileStorage(t)
	ctx := context.Background()
	err := s.update(ctx, func(state *fileState) error {
		state.Clients["failed"] = &Client{ID: "failed"}
		// A directory at the destination makes the final rename fail.
		require.NoError(t, os.Mkdir(path, 0o700))
		return nil
	})
	var renameError *os.LinkError
	require.ErrorAs(t, err, &renameError)
	require.Equal(t, "rename", renameError.Op)
	require.NoError(t, os.Remove(path))
	_, err = s.GetClient(ctx, "failed")
	require.ErrorIs(t, err, errorx.ErrInvalidClient)
	require.NoError(t, s.CreateClient(ctx, &Client{ID: "kept"}))
	reloaded, err := NewFileStorage(path)
	require.NoError(t, err)
	_, err = reloaded.GetClient(ctx, "failed")
	require.ErrorIs(t, err, errorx.ErrInvalidClient)
}

func TestFileStorageInstancesShareUpdates(t *testing.T) {
	s, path := newTestFileStorage(t)
	other, err := NewFileStorage(path)
	require.NoError(t, err)
	ctx := context.Background()
	results := make(chan error, 2)
	go func() { results <- s.CreateClient(ctx, &Client{ID: "first"}) }()
	go func() { results <- other.CreateClient(ctx, &Client{ID: "second"}) }()
	require.NoError(t, <-results)
	require.NoError(t, <-results)
	reloaded, err := NewFileStorage(path)
	require.NoError(t, err)
	for _, id := range []string{"first", "second"} {
		_, err := reloaded.GetClient(ctx, id)
		require.NoError(t, err, "missing client %s", id)
	}
}

func TestFileStorageRegistrationLimit(t *testing.T) {
	s, path := newTestFileStorage(t)
	ctx := context.Background()
	require.NoError(t, s.update(ctx, func(state *fileState) error {
		for i := range maxFileClients {
			id := strconv.Itoa(i)
			state.Clients[id] = &Client{ID: id}
		}
		return nil
	}))
	require.ErrorIs(t, s.CreateClient(ctx, &Client{ID: "extra"}), errorx.ErrClientRegistrationLimit)
	require.NoError(t, s.DeleteClient(ctx, "0"))
	require.NoError(t, s.CreateClient(ctx, &Client{ID: "extra"}))
	reloaded, err := NewFileStorage(path)
	require.NoError(t, err)
	_, err = reloaded.GetClient(ctx, "extra")
	require.NoError(t, err)
}

func TestFileStorageRedeemAuthorizationCode(t *testing.T) {
	s, path := newTestFileStorage(t)
	other, err := NewFileStorage(path)
	require.NoError(t, err)
	ctx := context.Background()
	expires := time.Now().Add(time.Hour).Unix()
	require.NoError(t, s.SaveAuthorizationCode(ctx, &AuthorizationCode{Code: "code", ExpiresAt: expires}))

	results := make(chan error, 2)
	go func() {
		results <- s.RedeemAuthorizationCode(ctx, "code", &Token{AccessToken: "a", ExpiresAt: expires})
	}()
	go func() {
		results <- other.RedeemAuthorizationCode(ctx, "code", &Token{AccessToken: "b", ExpiresAt: expires})
	}()
	successes := 0
	for range 2 {
		if err := <-results; err == nil {
			successes++
		} else {
			require.True(t, errors.Is(err, errorx.ErrInvalidGrant) || errors.Is(err, errorx.ErrAuthorizationCodeReused))
		}
	}
	require.Equal(t, 1, successes)
	reloaded, err := NewFileStorage(path)
	require.NoError(t, err)
	state, err := reloaded.load()
	require.NoError(t, err)
	// Redeemed codes are retained (flagged) so reuse can be detected later.
	require.Len(t, state.AuthorizationCodes, 1)
	require.True(t, state.AuthorizationCodes["code"].Redeemed)
	require.Len(t, state.Tokens, 1)
}

// Rotation state (refresh index + used tokens) must survive a reload so that
// replay detection keeps working across process restarts.
func TestFileStorage_RotateRefreshToken_Persisted(t *testing.T) {
	s, path := newTestFileStorage(t)
	ctx := context.Background()
	expires := time.Now().Add(time.Hour).Unix()

	require.NoError(t, s.SaveToken(ctx, &Token{
		AccessToken:  "at-1",
		TokenType:    "Bearer",
		RefreshToken: "rt-1",
		ClientID:     "cli",
		ExpiresAt:    expires,
	}))

	var successor *Token
	require.NoError(t, s.RotateRefreshToken(ctx, "rt-1", func(old *Token) (*Token, error) {
		require.Equal(t, "at-1", old.AccessToken)
		successor = &Token{
			AccessToken:  "at-2",
			TokenType:    "Bearer",
			RefreshToken: "rt-2",
			ClientID:     old.ClientID,
			Scope:        old.Scope,
			ExpiresAt:    expires,
		}
		return successor, nil
	}))

	// Reload from disk and replay rt-1: chain must be revoked.
	reloaded, err := NewFileStorage(path)
	require.NoError(t, err)
	err = reloaded.RotateRefreshToken(ctx, "rt-1", func(old *Token) (*Token, error) {
		t.Fatal("rotation callback must not run on replay")
		return nil, nil
	})
	require.ErrorIs(t, err, errorx.ErrRefreshTokenReplay)
	_, err = reloaded.GetToken(ctx, "at-2")
	require.ErrorIs(t, err, errorx.ErrInvalidGrant)
}
