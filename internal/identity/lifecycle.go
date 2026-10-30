package identity

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

var (
	ErrInvalidIdentityToken = errors.New("identity token is invalid or expired")
	ErrMFAAlreadyEnabled    = errors.New("multi-factor authentication is already enabled")
	ErrMFAEnrollment        = errors.New("multi-factor authentication enrollment is invalid")
)

type OneTimeToken struct {
	Token     string
	ExpiresAt time.Time
}

type MFAEnrollment struct {
	Secret string
	URI    string
}

func newMFAAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("MFA encryption key must contain exactly 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create MFA cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create MFA authenticated encryption: %w", err)
	}
	return aead, nil
}

func (service *AuthService) IssueEmailVerification(ctx context.Context, userID string) (OneTimeToken, error) {
	if err := validateIdentityUserID(userID); err != nil {
		return OneTimeToken{}, err
	}
	var verifiedAt sql.NullString
	if err := service.db.QueryRowContext(ctx, `SELECT email_verified_at FROM users WHERE id = ?`, userID).Scan(&verifiedAt); err != nil {
		return OneTimeToken{}, fmt.Errorf("load user verification state: %w", err)
	}
	if verifiedAt.Valid {
		return OneTimeToken{}, errors.New("email is already verified")
	}
	return service.issueIdentityToken(ctx, "email_verification_tokens", userID, service.verificationTTL)
}

func (service *AuthService) VerifyEmail(ctx context.Context, token string) error {
	digest, err := identityTokenDigest(token)
	if err != nil {
		return ErrInvalidIdentityToken
	}
	tx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin email verification: %w", err)
	}
	defer tx.Rollback()

	var userID string
	err = tx.QueryRowContext(ctx, `
		SELECT user_id FROM email_verification_tokens WHERE token_digest = ?
	`, digest).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInvalidIdentityToken
	}
	if err != nil {
		return fmt.Errorf("resolve email verification token: %w", err)
	}
	var lockedUserID string
	if err := tx.QueryRowContext(ctx, `SELECT id FROM users WHERE id = ? FOR UPDATE`, userID).Scan(&lockedUserID); err != nil {
		return fmt.Errorf("lock email verification user: %w", err)
	}
	var tokenID string
	err = tx.QueryRowContext(ctx, `
		SELECT id, user_id FROM email_verification_tokens
		WHERE token_digest = ? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > ?
		FOR UPDATE
	`, digest, service.now().UTC().Unix()).Scan(&tokenID, &userID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInvalidIdentityToken
	}
	if err != nil {
		return fmt.Errorf("load email verification token: %w", err)
	}
	now := service.now().UTC()
	if _, err := tx.ExecContext(ctx, `
		UPDATE users SET email_verified_at = COALESCE(email_verified_at, ?), updated_at = ? WHERE id = ?
	`, formatDatabaseTime(now), formatDatabaseTime(now), userID); err != nil {
		return fmt.Errorf("verify user email: %w", err)
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE email_verification_tokens SET consumed_at = ?
		WHERE id = ? AND consumed_at IS NULL AND revoked_at IS NULL
	`, now.Unix(), tokenID)
	if err != nil {
		return fmt.Errorf("consume email verification token: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return ErrInvalidIdentityToken
	}
	return tx.Commit()
}

func (service *AuthService) IssuePasswordReset(ctx context.Context, email string) (OneTimeToken, error) {
	normalizedEmail, err := normalizeEmail(email)
	if err != nil {
		return OneTimeToken{}, nil
	}
	var userID string
	err = service.db.QueryRowContext(ctx, `SELECT id FROM users WHERE email = ? AND status = 'active'`, normalizedEmail).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return OneTimeToken{}, nil
	}
	if err != nil {
		return OneTimeToken{}, fmt.Errorf("load password reset user: %w", err)
	}
	return service.issueIdentityToken(ctx, "password_reset_tokens", userID, service.resetTTL)
}

func (service *AuthService) ResetPassword(ctx context.Context, token, password string) error {
	passwordHash, err := hashPassword(password, service.passwordParams, service.random)
	if err != nil {
		return err
	}
	digest, err := identityTokenDigest(token)
	if err != nil {
		return ErrInvalidIdentityToken
	}
	tx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin password reset: %w", err)
	}
	defer tx.Rollback()

	var userID string
	err = tx.QueryRowContext(ctx, `
		SELECT user_id FROM password_reset_tokens WHERE token_digest = ?
	`, digest).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInvalidIdentityToken
	}
	if err != nil {
		return fmt.Errorf("resolve password reset token: %w", err)
	}
	var lockedUserID string
	if err := tx.QueryRowContext(ctx, `SELECT id FROM users WHERE id = ? FOR UPDATE`, userID).Scan(&lockedUserID); err != nil {
		return fmt.Errorf("lock password reset user: %w", err)
	}
	var tokenID string
	err = tx.QueryRowContext(ctx, `
		SELECT id, user_id FROM password_reset_tokens
		WHERE token_digest = ? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > ?
		FOR UPDATE
	`, digest, service.now().UTC().Unix()).Scan(&tokenID, &userID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInvalidIdentityToken
	}
	if err != nil {
		return fmt.Errorf("load password reset token: %w", err)
	}
	now := service.now().UTC().Unix()
	if _, err := tx.ExecContext(ctx, `
		UPDATE password_credentials SET password_hash = ?, password_changed_at = ? WHERE user_id = ?
	`, passwordHash, now, userID); err != nil {
		return fmt.Errorf("replace password credential: %w", err)
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE password_reset_tokens SET consumed_at = ?
		WHERE id = ? AND consumed_at IS NULL AND revoked_at IS NULL
	`, now, tokenID)
	if err != nil {
		return fmt.Errorf("consume password reset token: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return ErrInvalidIdentityToken
	}
	if _, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE user_id = ?`, now, userID); err != nil {
		return fmt.Errorf("revoke password reset sessions: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE mcp_oauth_grants SET revoked_at = COALESCE(revoked_at, ?) WHERE user_id = ?`, now, userID); err != nil {
		return fmt.Errorf("revoke password reset MCP grants: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE platform_admin_sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE user_id = ?`, now, userID); err != nil {
		return fmt.Errorf("revoke password reset admin sessions: %w", err)
	}
	return tx.Commit()
}

func (service *AuthService) BeginMFAEnrollment(ctx context.Context, userID, currentPassword string) (MFAEnrollment, error) {
	if err := validateIdentityUserID(userID); err != nil {
		return MFAEnrollment{}, err
	}
	tx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return MFAEnrollment{}, fmt.Errorf("begin MFA enrollment: %w", err)
	}
	defer tx.Rollback()

	var email, passwordHash string
	var confirmedAt sql.NullInt64
	err = tx.QueryRowContext(ctx, `
		SELECT u.email, c.password_hash, m.confirmed_at
		FROM users u
		JOIN password_credentials c ON c.user_id = u.id
		LEFT JOIN mfa_methods m ON m.user_id = u.id
		WHERE u.id = ?
		FOR UPDATE
	`, userID).Scan(&email, &passwordHash, &confirmedAt)
	if err != nil || !verifyPassword(currentPassword, passwordHash) {
		return MFAEnrollment{}, ErrInvalidCredentials
	}
	if confirmedAt.Valid {
		return MFAEnrollment{}, ErrMFAAlreadyEnabled
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "JoeLog", AccountName: email})
	if err != nil {
		return MFAEnrollment{}, fmt.Errorf("generate TOTP secret: %w", err)
	}
	nonce := make([]byte, service.mfaAEAD.NonceSize())
	if _, err := io.ReadFull(service.random, nonce); err != nil {
		return MFAEnrollment{}, fmt.Errorf("generate MFA nonce: %w", err)
	}
	encryptedSecret := service.mfaAEAD.Seal(nil, nonce, []byte(key.Secret()), []byte(userID))
	methodID, err := uuid.NewV7()
	if err != nil {
		return MFAEnrollment{}, fmt.Errorf("generate MFA method ID: %w", err)
	}
	now := service.now().UTC().Unix()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO mfa_methods (id, user_id, kind, encrypted_secret, secret_nonce, created_at, updated_at)
		VALUES (?, ?, 'totp', ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			encrypted_secret = VALUES(encrypted_secret),
			secret_nonce = VALUES(secret_nonce),
			updated_at = VALUES(updated_at)
	`, methodID.String(), userID, encryptedSecret, nonce, now, now); err != nil {
		return MFAEnrollment{}, fmt.Errorf("store MFA enrollment: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return MFAEnrollment{}, fmt.Errorf("commit MFA enrollment: %w", err)
	}
	return MFAEnrollment{Secret: key.Secret(), URI: key.URL()}, nil
}

func (service *AuthService) ConfirmMFAEnrollment(ctx context.Context, userID, code string) ([]string, error) {
	tx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, fmt.Errorf("begin MFA confirmation: %w", err)
	}
	defer tx.Rollback()
	methodID, secret, confirmed, err := service.loadMFASecretForUpdate(ctx, tx, userID)
	if err != nil || confirmed {
		return nil, ErrMFAEnrollment
	}
	if !validateTOTP(code, secret, service.now().UTC()) {
		return nil, ErrMFAEnrollment
	}
	recoveryCodes, recoveryDigests, err := service.generateRecoveryCodes(8)
	if err != nil {
		return nil, err
	}
	now := service.now().UTC().Unix()
	result, err := tx.ExecContext(ctx, `
		UPDATE mfa_methods SET confirmed_at = ?, updated_at = ?
		WHERE id = ? AND user_id = ? AND confirmed_at IS NULL
	`, now, now, methodID, userID)
	if err != nil {
		return nil, fmt.Errorf("confirm MFA method: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return nil, ErrMFAEnrollment
	}
	for _, digest := range recoveryDigests {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO mfa_recovery_codes (method_id, code_digest, created_at) VALUES (?, ?, ?)
		`, methodID, digest, now); err != nil {
			return nil, fmt.Errorf("store MFA recovery code: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit MFA confirmation: %w", err)
	}
	return recoveryCodes, nil
}

func (service *AuthService) AuthenticateWithMFA(ctx context.Context, email, password, code string) (User, error) {
	user, err := service.Authenticate(ctx, email, password)
	if err != nil {
		return User{}, err
	}
	enabled, err := service.MFAEnabled(ctx, user.ID)
	if err != nil {
		return User{}, err
	}
	if !enabled {
		return user, nil
	}
	if err := service.VerifySecondFactor(ctx, user.ID, code); err != nil {
		return User{}, ErrInvalidCredentials
	}
	return user, nil
}

func (service *AuthService) MFAEnabled(ctx context.Context, userID string) (bool, error) {
	if err := validateIdentityUserID(userID); err != nil {
		return false, err
	}
	var enabled int
	if err := service.db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM mfa_methods WHERE user_id = ? AND confirmed_at IS NOT NULL)
	`, userID).Scan(&enabled); err != nil {
		return false, fmt.Errorf("load MFA status: %w", err)
	}
	return enabled == 1, nil
}

func (service *AuthService) VerifySecondFactor(ctx context.Context, userID, code string) error {
	tx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin second-factor verification: %w", err)
	}
	defer tx.Rollback()
	methodID, secret, confirmed, err := service.loadMFASecretForUpdate(ctx, tx, userID)
	if err != nil || !confirmed {
		return ErrInvalidCredentials
	}
	now := service.now().UTC()
	if validateTOTP(code, secret, now) {
		step := now.Unix() / 30
		var lastUsedStep sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT last_used_step FROM mfa_methods WHERE id = ?`, methodID).Scan(&lastUsedStep); err != nil {
			return fmt.Errorf("load last TOTP time step: %w", err)
		}
		if lastUsedStep.Valid && lastUsedStep.Int64 >= step {
			return ErrInvalidCredentials
		}
		result, err := tx.ExecContext(ctx, `
			UPDATE mfa_methods SET last_used_step = ?, updated_at = ?
			WHERE id = ? AND confirmed_at IS NOT NULL
			  AND (last_used_step IS NULL OR last_used_step < ?)
		`, step, now.Unix(), methodID, step)
		if err != nil {
			return fmt.Errorf("consume TOTP time step: %w", err)
		}
		affected, err := result.RowsAffected()
		if err == nil && affected == 1 {
			if err := tx.Commit(); err != nil {
				return fmt.Errorf("commit TOTP time step: %w", err)
			}
			return nil
		}
		return ErrInvalidCredentials
	}
	normalizedCode := normalizeRecoveryCode(code)
	if normalizedCode == "" {
		return ErrInvalidCredentials
	}
	digest := sha256.Sum256([]byte(normalizedCode))
	var usedAt sql.NullInt64
	err = tx.QueryRowContext(ctx, `
		SELECT used_at FROM mfa_recovery_codes
		WHERE method_id = ? AND code_digest = ?
		FOR UPDATE
	`, methodID, digest[:]).Scan(&usedAt)
	if errors.Is(err, sql.ErrNoRows) || usedAt.Valid {
		return ErrInvalidCredentials
	}
	if err != nil {
		return fmt.Errorf("lock MFA recovery code: %w", err)
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE mfa_recovery_codes SET used_at = ?
		WHERE method_id = ? AND code_digest = ? AND used_at IS NULL
	`, now.Unix(), methodID, digest[:])
	if err != nil {
		return fmt.Errorf("consume MFA recovery code: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil || affected != 1 {
		return ErrInvalidCredentials
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit MFA recovery code: %w", err)
	}
	return nil
}

func (service *AuthService) issueIdentityToken(ctx context.Context, table, userID string, ttl time.Duration) (OneTimeToken, error) {
	if table != "email_verification_tokens" && table != "password_reset_tokens" {
		return OneTimeToken{}, errors.New("unsupported identity token type")
	}
	rawToken := make([]byte, 32)
	if _, err := io.ReadFull(service.random, rawToken); err != nil {
		return OneTimeToken{}, fmt.Errorf("generate identity token: %w", err)
	}
	digest := sha256.Sum256(rawToken)
	id, err := uuid.NewV7()
	if err != nil {
		return OneTimeToken{}, fmt.Errorf("generate identity token ID: %w", err)
	}
	now := service.now().UTC()
	expiresAt := now.Add(ttl)
	tx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return OneTimeToken{}, fmt.Errorf("begin identity token issuance: %w", err)
	}
	defer tx.Rollback()
	if table == "email_verification_tokens" {
		var verifiedAt sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT email_verified_at FROM users WHERE id = ? FOR UPDATE`, userID).Scan(&verifiedAt); err != nil {
			return OneTimeToken{}, fmt.Errorf("lock identity token user: %w", err)
		}
		if verifiedAt.Valid {
			return OneTimeToken{}, errors.New("email is already verified")
		}
	} else {
		var lockedUserID string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM users WHERE id = ? FOR UPDATE`, userID).Scan(&lockedUserID); err != nil {
			return OneTimeToken{}, fmt.Errorf("lock identity token user: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE `+table+` SET revoked_at = ? WHERE user_id = ? AND consumed_at IS NULL AND revoked_at IS NULL`, now.Unix(), userID); err != nil {
		return OneTimeToken{}, fmt.Errorf("revoke previous identity token: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO `+table+` (id, user_id, token_digest, expires_at, created_at) VALUES (?, ?, ?, ?, ?)`, id.String(), userID, digest[:], expiresAt.Unix(), now.Unix()); err != nil {
		return OneTimeToken{}, fmt.Errorf("store identity token: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return OneTimeToken{}, fmt.Errorf("commit identity token issuance: %w", err)
	}
	return OneTimeToken{Token: base64.RawURLEncoding.EncodeToString(rawToken), ExpiresAt: expiresAt}, nil
}

func (service *AuthService) loadMFASecret(ctx context.Context, userID string) (string, string, bool, error) {
	return service.loadMFASecretWithQuery(ctx, service.db, userID, false)
}

func (service *AuthService) loadMFASecretForUpdate(ctx context.Context, tx *sql.Tx, userID string) (string, string, bool, error) {
	return service.loadMFASecretWithQuery(ctx, tx, userID, true)
}

func (service *AuthService) loadMFASecretWithQuery(ctx context.Context, query interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, userID string, forUpdate bool) (string, string, bool, error) {
	if err := validateIdentityUserID(userID); err != nil {
		return "", "", false, err
	}
	var methodID string
	var encryptedSecret, nonce []byte
	var confirmedAt sql.NullInt64
	statement := `
		SELECT id, encrypted_secret, secret_nonce, confirmed_at FROM mfa_methods WHERE user_id = ?
	`
	if forUpdate {
		statement += ` FOR UPDATE`
	}
	err := query.QueryRowContext(ctx, statement, userID).Scan(&methodID, &encryptedSecret, &nonce, &confirmedAt)
	if err != nil {
		return "", "", false, err
	}
	secret, err := service.mfaAEAD.Open(nil, nonce, encryptedSecret, []byte(userID))
	if err != nil {
		return "", "", false, errors.New("decrypt MFA secret")
	}
	return methodID, string(secret), confirmedAt.Valid, nil
}

func (service *AuthService) generateRecoveryCodes(count int) ([]string, [][]byte, error) {
	codes := make([]string, 0, count)
	digests := make([][]byte, 0, count)
	for range count {
		raw := make([]byte, 8)
		if _, err := io.ReadFull(service.random, raw); err != nil {
			return nil, nil, fmt.Errorf("generate MFA recovery code: %w", err)
		}
		encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
		code := encoded[:5] + "-" + encoded[5:10] + "-" + encoded[10:]
		digest := sha256.Sum256([]byte(encoded))
		codes = append(codes, code)
		digests = append(digests, digest[:])
	}
	return codes, digests, nil
}

func validateTOTP(code, secret string, now time.Time) bool {
	valid, err := totp.ValidateCustom(strings.TrimSpace(code), secret, now, totp.ValidateOpts{
		Period:    30,
		Skew:      1,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	return err == nil && valid
}

func identityTokenDigest(token string) ([]byte, error) {
	rawToken, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(rawToken) != 32 {
		return nil, ErrInvalidIdentityToken
	}
	digest := sha256.Sum256(rawToken)
	return digest[:], nil
}

func normalizeRecoveryCode(code string) string {
	code = strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(code), "-", ""))
	if len(code) != 13 {
		return ""
	}
	for _, character := range code {
		if !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", character) {
			return ""
		}
	}
	return code
}

func validateIdentityUserID(value string) error {
	parsed, err := uuid.Parse(value)
	if err != nil || parsed.String() != value {
		return errors.New("user ID must be a canonical UUID")
	}
	return nil
}
