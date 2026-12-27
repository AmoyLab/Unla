package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/amoylab/unla/internal/common/cnst"
	"github.com/amoylab/unla/internal/common/errorx"
	"github.com/amoylab/unla/pkg/utils"
)

// RedisStorage implements the Store interface using Redis
type RedisStorage struct {
	client redis.UniversalClient
}

// NewRedisStorage creates a new Redis storage instance
func NewRedisStorage(clusterType, addr, masterName string, username, password, sentinelUsername, sentinelPassword string, db int) (*RedisStorage, error) {
	addrs := utils.SplitByMultipleDelimiters(addr, ";", ",")
	redisOptions := &redis.UniversalOptions{
		Addrs:    addrs,
		Username: username,
		Password: password,
	}
	redisOptions.IsClusterMode = clusterType == cnst.RedisClusterTypeCluster
	if clusterType == cnst.RedisClusterTypeSentinel {
		redisOptions.MasterName = masterName
		redisOptions.SentinelUsername = sentinelUsername
		redisOptions.SentinelPassword = sentinelPassword
	}
	if clusterType != cnst.RedisClusterTypeCluster {
		// can not set db in cluster mode
		redisOptions.DB = db
	}
	client := redis.NewUniversalClient(redisOptions)

	// Test connection
	ctx := context.Background()
	if err := client.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("failed to connect to Redis: %w", err)
	}

	return &RedisStorage{
		client: client,
	}, nil
}

// key prefixes for different types of data
const (
	clientPrefix            = "oauth:client:"
	authorizationCodePrefix = "oauth:code:"
	tokenPrefix             = "oauth:token:"
	refreshPrefix           = "oauth:refresh:"
	usedRefreshPrefix       = "oauth:used-refresh:"
)

// GetClient retrieves a client by ID
func (s *RedisStorage) GetClient(ctx context.Context, clientID string) (*Client, error) {
	data, err := s.client.Get(ctx, clientPrefix+clientID).Bytes()
	if err != nil {
		if err == redis.Nil {
			return nil, errorx.ErrInvalidClient
		}
		return nil, err
	}

	var client Client
	if err := json.Unmarshal(data, &client); err != nil {
		return nil, err
	}
	return &client, nil
}

// CreateClient creates a new client
func (s *RedisStorage) CreateClient(ctx context.Context, client *Client) error {
	// Check if client already exists
	exists, err := s.client.Exists(ctx, clientPrefix+client.ID).Result()
	if err != nil {
		return err
	}
	if exists == 1 {
		return errorx.ErrClientAlreadyExists
	}

	now := time.Now().Unix()
	client.CreatedAt = now
	client.UpdatedAt = now

	data, err := json.Marshal(client)
	if err != nil {
		return err
	}

	return s.client.Set(ctx, clientPrefix+client.ID, data, 0).Err()
}

// UpdateClient updates an existing client
func (s *RedisStorage) UpdateClient(ctx context.Context, client *Client) error {
	exists, err := s.client.Exists(ctx, clientPrefix+client.ID).Result()
	if err != nil {
		return err
	}
	if exists == 0 {
		return errorx.ErrInvalidClient
	}

	client.UpdatedAt = time.Now().Unix()
	data, err := json.Marshal(client)
	if err != nil {
		return err
	}

	return s.client.Set(ctx, clientPrefix+client.ID, data, 0).Err()
}

// DeleteClient deletes a client
func (s *RedisStorage) DeleteClient(ctx context.Context, clientID string) error {
	exists, err := s.client.Exists(ctx, clientPrefix+clientID).Result()
	if err != nil {
		return err
	}
	if exists == 0 {
		return errorx.ErrInvalidClient
	}

	return s.client.Del(ctx, clientPrefix+clientID).Err()
}

// SaveAuthorizationCode saves an authorization code
func (s *RedisStorage) SaveAuthorizationCode(ctx context.Context, code *AuthorizationCode) error {
	code.CreatedAt = time.Now().Unix()
	data, err := json.Marshal(code)
	if err != nil {
		return err
	}

	ttl := time.Duration(code.ExpiresAt-code.CreatedAt) * time.Second
	return s.client.Set(ctx, authorizationCodePrefix+code.Code, data, ttl).Err()
}

// GetAuthorizationCode retrieves an authorization code
func (s *RedisStorage) GetAuthorizationCode(ctx context.Context, code string) (*AuthorizationCode, error) {
	data, err := s.client.Get(ctx, authorizationCodePrefix+code).Bytes()
	if err != nil {
		if err == redis.Nil {
			return nil, errorx.ErrInvalidGrant
		}
		return nil, err
	}

	var authCode AuthorizationCode
	if err := json.Unmarshal(data, &authCode); err != nil {
		return nil, err
	}

	if authCode.ExpiresAt < time.Now().Unix() {
		s.client.Del(ctx, authorizationCodePrefix+code)
		return nil, errorx.ErrAuthorizationCodeExpired
	}

	return &authCode, nil
}

// DeleteAuthorizationCode deletes an authorization code
func (s *RedisStorage) DeleteAuthorizationCode(ctx context.Context, code string) error {
	deleted, err := s.client.Del(ctx, authorizationCodePrefix+code).Result()
	if err != nil {
		return err
	}
	if deleted == 0 {
		return errorx.ErrInvalidGrant
	}
	return nil
}

// RedeemAuthorizationCode marks the code redeemed and stores the token it
// issued. Codes stay retrievable after redemption so reuse can be detected and
// the tokens they issued revoked (RFC 6749 §4.1.2).
func (s *RedisStorage) RedeemAuthorizationCode(ctx context.Context, code string, token *Token) error {
	data, err := s.client.Get(ctx, authorizationCodePrefix+code).Bytes()
	if err != nil {
		if err == redis.Nil {
			return errorx.ErrInvalidGrant
		}
		return err
	}

	var authCode AuthorizationCode
	if err := json.Unmarshal(data, &authCode); err != nil {
		return err
	}
	now := time.Now().Unix()
	if authCode.ExpiresAt <= now {
		s.client.Del(ctx, authorizationCodePrefix+code)
		return errorx.ErrAuthorizationCodeExpired
	}
	if authCode.Redeemed {
		return errorx.ErrAuthorizationCodeReused
	}

	// Keep the code around (flagged as redeemed) until it expires naturally.
	authCode.Redeemed = true
	updated, err := json.Marshal(authCode)
	if err != nil {
		return err
	}
	ttl := time.Duration(authCode.ExpiresAt-now) * time.Second
	if err := s.client.Set(ctx, authorizationCodePrefix+code, updated, ttl).Err(); err != nil {
		return err
	}
	return s.SaveToken(ctx, token)
}

// DeleteTokensByAuthorizationCode revokes every token issued from the code.
func (s *RedisStorage) DeleteTokensByAuthorizationCode(ctx context.Context, code string) error {
	iter := s.client.Scan(ctx, 0, tokenPrefix+"*", 0).Iterator()
	for iter.Next(ctx) {
		key := iter.Val()
		data, err := s.client.Get(ctx, key).Bytes()
		if err != nil {
			continue
		}

		var token Token
		if err := json.Unmarshal(data, &token); err != nil {
			continue
		}

		if token.AuthorizationCode == code {
			s.client.Del(ctx, key)
			if token.RefreshToken != "" {
				s.client.Del(ctx, refreshPrefix+token.RefreshToken)
			}
		}
	}

	return iter.Err()
}

// SaveToken saves a token
func (s *RedisStorage) SaveToken(ctx context.Context, token *Token) error {
	token.CreatedAt = time.Now().Unix()
	data, err := json.Marshal(token)
	if err != nil {
		return err
	}

	ttl := time.Duration(token.ExpiresAt-token.CreatedAt) * time.Second
	return s.client.Set(ctx, tokenPrefix+token.AccessToken, data, ttl).Err()
}

// GetToken retrieves a token
func (s *RedisStorage) GetToken(ctx context.Context, accessToken string) (*Token, error) {
	data, err := s.client.Get(ctx, tokenPrefix+accessToken).Bytes()
	if err != nil {
		if err == redis.Nil {
			return nil, errorx.ErrInvalidGrant
		}
		return nil, err
	}

	var token Token
	if err := json.Unmarshal(data, &token); err != nil {
		return nil, err
	}

	if token.ExpiresAt < time.Now().Unix() {
		s.client.Del(ctx, tokenPrefix+accessToken)
		return nil, errorx.ErrTokenExpired
	}

	return &token, nil
}

// DeleteToken deletes a token
func (s *RedisStorage) DeleteToken(ctx context.Context, accessToken string) error {
	exists, err := s.client.Exists(ctx, tokenPrefix+accessToken).Result()
	if err != nil {
		return err
	}
	if exists == 0 {
		return errorx.ErrInvalidGrant
	}

	return s.client.Del(ctx, tokenPrefix+accessToken).Err()
}

// DeleteTokensByClientID deletes tokens belonging to a client.
//
// Warning: in Redis Cluster mode, SCAN does not iterate over all primary nodes.
// This method may leave tokens undeleted even when it returns nil; do not rely
// on it to revoke all tokens for a client in Cluster mode.
func (s *RedisStorage) DeleteTokensByClientID(ctx context.Context, clientID string) error {
	// Get all tokens
	iter := s.client.Scan(ctx, 0, tokenPrefix+"*", 0).Iterator()
	for iter.Next(ctx) {
		key := iter.Val()
		data, err := s.client.Get(ctx, key).Bytes()
		if err != nil {
			continue
		}

		var token Token
		if err := json.Unmarshal(data, &token); err != nil {
			continue
		}

		if token.ClientID == clientID {
			s.client.Del(ctx, key)
			if token.RefreshToken != "" {
				s.client.Del(ctx, refreshPrefix+token.RefreshToken)
			}
		}
	}

	return iter.Err()
}

// RotateRefreshToken consumes an active refresh token and stores the successor
// minted by rotate. Replaying an already-consumed refresh token revokes the
// owning client's whole token chain.
//
// Note: the consume/mark-used steps span multiple keys and are therefore not
// atomic under Redis Cluster; a concurrent replay race could slip through.
func (s *RedisStorage) RotateRefreshToken(ctx context.Context, oldRefreshToken string, rotate func(old *Token) (*Token, error)) error {
	data, err := s.client.Get(ctx, refreshPrefix+oldRefreshToken).Bytes()
	switch {
	case err == redis.Nil:
		// Not an active refresh token — was it already consumed (replay)?
		usedData, usedErr := s.client.Get(ctx, usedRefreshPrefix+oldRefreshToken).Bytes()
		if usedErr == nil {
			var used UsedRefreshToken
			if err := json.Unmarshal(usedData, &used); err == nil {
				s.DeleteTokensByClientID(ctx, used.ClientID)
				return errorx.ErrRefreshTokenReplay
			}
		}
		return errorx.ErrInvalidGrant
	case err != nil:
		return err
	}

	var old Token
	if err := json.Unmarshal(data, &old); err != nil {
		return err
	}
	now := time.Now().Unix()
	if old.ExpiresAt < now {
		s.client.Del(ctx, refreshPrefix+oldRefreshToken)
		return errorx.ErrInvalidGrant
	}

	newToken, err := rotate(&old)
	if err != nil {
		return err
	}

	if err := s.SaveToken(ctx, newToken); err != nil {
		return err
	}

	// Mark the old refresh token as consumed so replays revoke the chain.
	used, err := json.Marshal(UsedRefreshToken{ClientID: old.ClientID, ExpiresAt: old.ExpiresAt})
	if err != nil {
		return err
	}
	ttl := time.Duration(old.ExpiresAt-now) * time.Second
	s.client.Set(ctx, usedRefreshPrefix+oldRefreshToken, used, ttl)
	s.client.Del(ctx, refreshPrefix+oldRefreshToken)

	if newToken.RefreshToken != "" {
		newData, err := json.Marshal(newToken)
		if err != nil {
			return err
		}
		newTTL := time.Duration(newToken.ExpiresAt-now) * time.Second
		s.client.Set(ctx, refreshPrefix+newToken.RefreshToken, newData, newTTL)
	}
	return nil
}
