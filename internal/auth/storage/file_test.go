package storage

import (
	"context"
	"os"
	"path/filepath"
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
	_, err = s2.GetClient(ctx, "c1")
	assert.ErrorIs(t, err, errorx.ErrInvalidClient)
}

func TestFileStorageAuthorizationCodes(t *testing.T) {
	s, _ := newTestFileStorage(t)
	ctx := context.Background()

	code := &AuthorizationCode{Code: "ac1", ClientID: "c1", ExpiresAt: time.Now().Add(time.Hour).Unix()}
	require.NoError(t, s.SaveAuthorizationCode(ctx, code))
	got, err := s.GetAuthorizationCode(ctx, "ac1")
	require.NoError(t, err)
	assert.Equal(t, "ac1", got.Code)
	require.NoError(t, s.DeleteAuthorizationCode(ctx, "ac1"))
	_, err = s.GetAuthorizationCode(ctx, "ac1")
	assert.ErrorIs(t, err, errorx.ErrInvalidGrant)

	// expired code is pruned at save time, so it reads back as missing
	exp := &AuthorizationCode{Code: "ac2", ClientID: "c1", ExpiresAt: time.Now().Add(-time.Hour).Unix()}
	require.NoError(t, s.SaveAuthorizationCode(ctx, exp))
	_, err = s.GetAuthorizationCode(ctx, "ac2")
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
	_, err = s.GetToken(ctx, "at1")
	assert.ErrorIs(t, err, errorx.ErrInvalidGrant)
}

func TestFileStoragePrunesExpiredOnPersist(t *testing.T) {
	s, path := newTestFileStorage(t)
	ctx := context.Background()

	tok := &Token{AccessToken: "expired", ClientID: "c1", ExpiresAt: time.Now().Add(-time.Minute).Unix()}
	require.NoError(t, s.SaveToken(ctx, tok))

	// valid token saved later should trigger prune of the expired one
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
