package delegation

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
)

func (s *OAuthServer) SaveAuthorizationReturn(ctx context.Context, uri string) (string, error) {
	if len(uri) > 8192 {
		return "", errors.New("authorization request exceeds 8192 bytes")
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(random[:])
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var singleton int
	if err := tx.QueryRowContext(ctx, `SELECT singleton_id FROM mcp_oauth_registration_budget WHERE singleton_id = 1 FOR UPDATE`).Scan(&singleton); err != nil {
		return "", err
	}
	now := time.Now().UTC().Unix()
	if _, err := tx.ExecContext(ctx, `DELETE FROM mcp_oauth_authorization_returns WHERE expires_at <= ?`, now); err != nil {
		return "", err
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM mcp_oauth_authorization_returns`).Scan(&count); err != nil {
		return "", err
	}
	if count >= 4096 {
		return "", errors.New("pending authorization capacity reached; retry after five minutes")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO mcp_oauth_authorization_returns (token_digest, request_uri, expires_at) VALUES (?, ?, ?)`, credentialDigest(token), []byte(uri), now+300); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return token, nil
}

func (s *OAuthServer) ConsumeAuthorizationReturn(ctx context.Context, token string) (string, error) {
	if len(token) != 43 {
		return "", errors.New("pending authorization token is invalid")
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var uri []byte
	if err := tx.QueryRowContext(ctx, `SELECT request_uri FROM mcp_oauth_authorization_returns WHERE token_digest = ? AND expires_at > ? FOR UPDATE`, credentialDigest(token), time.Now().UTC().Unix()).Scan(&uri); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", errors.New("pending authorization expired or was already used; restart the client connection")
		}
		return "", fmt.Errorf("load pending authorization: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM mcp_oauth_authorization_returns WHERE token_digest = ?`, credentialDigest(token)); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return string(uri), nil
}
