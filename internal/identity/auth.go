package identity

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
)

var (
	ErrEmailUnavailable   = errors.New("email is unavailable")
	ErrInvalidCredentials = errors.New("invalid email or password")
	ErrInvalidSession     = errors.New("invalid session")
)

type RegistrationInput struct {
	Email       string
	DisplayName string
	Password    string
}

type SessionToken struct {
	Token     string
	ExpiresAt time.Time
	UserID    string
}

type authOptions struct {
	passwordParams   passwordParams
	sessionTTL       time.Duration
	verificationTTL  time.Duration
	passwordResetTTL time.Duration
	mfaEncryptionKey []byte
	random           io.Reader
	now              func() time.Time
}

type AuthService struct {
	db              *sql.DB
	passwordParams  passwordParams
	sessionTTL      time.Duration
	verificationTTL time.Duration
	resetTTL        time.Duration
	random          io.Reader
	now             func() time.Time
	dummyCredential string
	mfaAEAD         cipher.AEAD
}

func NewAuthService(db *sql.DB, mfaEncryptionKeys ...[]byte) (*AuthService, error) {
	if len(mfaEncryptionKeys) > 1 {
		return nil, errors.New("provide at most one MFA encryption key")
	}
	var mfaEncryptionKey []byte
	if len(mfaEncryptionKeys) == 1 {
		mfaEncryptionKey = mfaEncryptionKeys[0]
	}
	return newAuthService(db, authOptions{
		passwordParams:   defaultPasswordParams,
		sessionTTL:       12 * time.Hour,
		verificationTTL:  24 * time.Hour,
		passwordResetTTL: time.Hour,
		mfaEncryptionKey: mfaEncryptionKey,
		random:           rand.Reader,
		now:              time.Now,
	})
}

func newAuthService(db *sql.DB, options authOptions) (*AuthService, error) {
	if db == nil {
		return nil, errors.New("authentication database must not be nil")
	}
	if options.sessionTTL <= 0 {
		return nil, errors.New("session TTL must be greater than zero")
	}
	if options.random == nil || options.now == nil {
		return nil, errors.New("authentication dependencies must not be nil")
	}
	if options.verificationTTL <= 0 {
		options.verificationTTL = 24 * time.Hour
	}
	if options.passwordResetTTL <= 0 {
		options.passwordResetTTL = time.Hour
	}
	if len(options.mfaEncryptionKey) == 0 {
		options.mfaEncryptionKey = make([]byte, 32)
		if _, err := io.ReadFull(options.random, options.mfaEncryptionKey); err != nil {
			return nil, fmt.Errorf("generate ephemeral MFA encryption key: %w", err)
		}
	}
	mfaAEAD, err := newMFAAEAD(options.mfaEncryptionKey)
	if err != nil {
		return nil, err
	}
	dummyCredential, err := hashPassword("not-a-real-password", options.passwordParams, options.random)
	if err != nil {
		return nil, fmt.Errorf("create dummy credential: %w", err)
	}
	return &AuthService{
		db:              db,
		passwordParams:  options.passwordParams,
		sessionTTL:      options.sessionTTL,
		verificationTTL: options.verificationTTL,
		resetTTL:        options.passwordResetTTL,
		random:          options.random,
		now:             options.now,
		dummyCredential: dummyCredential,
		mfaAEAD:         mfaAEAD,
	}, nil
}

func (service *AuthService) Register(ctx context.Context, input RegistrationInput) (User, error) {
	email, err := normalizeEmail(input.Email)
	if err != nil {
		return User{}, err
	}
	displayName, err := normalizeDisplayName(input.DisplayName)
	if err != nil {
		return User{}, err
	}
	passwordHash, err := hashPassword(input.Password, service.passwordParams, service.random)
	if err != nil {
		return User{}, err
	}
	id, err := uuid.NewV7()
	if err != nil {
		return User{}, fmt.Errorf("generate user ID: %w", err)
	}

	tx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return User{}, fmt.Errorf("begin registration transaction: %w", err)
	}
	defer tx.Rollback()

	now := service.now().UTC()
	timestamp := formatDatabaseTime(now)
	user := User{
		ID:          id.String(),
		Email:       email,
		DisplayName: displayName,
		CreatedAt:   timestamp,
		UpdatedAt:   timestamp,
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO users (id, email, display_name, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)
	`, user.ID, user.Email, user.DisplayName, user.CreatedAt, user.UpdatedAt)
	if err != nil {
		if isDuplicateKey(err) {
			return User{}, ErrEmailUnavailable
		}
		return User{}, fmt.Errorf("register user: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO password_credentials (user_id, password_hash, password_changed_at, created_at)
		VALUES (?, ?, ?, ?)
	`, user.ID, passwordHash, now.Unix(), now.Unix()); err != nil {
		return User{}, fmt.Errorf("create password credential: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return User{}, fmt.Errorf("commit registration: %w", err)
	}
	return user, nil
}

func (service *AuthService) Authenticate(ctx context.Context, email, password string) (User, error) {
	normalizedEmail, err := normalizeEmail(email)
	if err != nil {
		_ = verifyPassword(password, service.dummyCredential)
		return User{}, ErrInvalidCredentials
	}

	var user User
	var passwordHash string
	err = service.db.QueryRowContext(ctx, `
		SELECT u.id, u.email, u.display_name, u.email_verified_at, u.created_at, u.updated_at, c.password_hash
		FROM users u
		JOIN password_credentials c ON c.user_id = u.id
		WHERE u.email = ? AND u.status = 'active'
	`, normalizedEmail).Scan(
		&user.ID,
		&user.Email,
		&user.DisplayName,
		&user.EmailVerifiedAt,
		&user.CreatedAt,
		&user.UpdatedAt,
		&passwordHash,
	)
	if errors.Is(err, sql.ErrNoRows) {
		_ = verifyPassword(password, service.dummyCredential)
		return User{}, ErrInvalidCredentials
	}
	if err != nil {
		return User{}, fmt.Errorf("load password credential: %w", err)
	}
	if !verifyPassword(password, passwordHash) {
		return User{}, ErrInvalidCredentials
	}
	return user, nil
}

func (service *AuthService) StartSession(ctx context.Context, userID, audienceHost string) (SessionToken, error) {
	parsedUserID, err := uuid.Parse(userID)
	if err != nil || parsedUserID.String() != userID {
		return SessionToken{}, errors.New("user ID must be a canonical UUID")
	}
	audienceHost, err = normalizeAudienceHost(audienceHost)
	if err != nil {
		return SessionToken{}, err
	}

	rawToken := make([]byte, 32)
	if _, err := io.ReadFull(service.random, rawToken); err != nil {
		return SessionToken{}, fmt.Errorf("generate session token: %w", err)
	}
	digest := sha256.Sum256(rawToken)
	sessionID, err := uuid.NewV7()
	if err != nil {
		return SessionToken{}, fmt.Errorf("generate session ID: %w", err)
	}
	now := service.now().UTC()
	expiresAt := now.Add(service.sessionTTL)
	result, err := service.db.ExecContext(ctx, `
		INSERT INTO sessions (id, user_id, token_digest, audience_host, expires_at, created_at)
		SELECT ?, id, ?, ?, ?, ? FROM users WHERE id = ? AND status = 'active'
	`, sessionID.String(), digest[:], audienceHost, expiresAt.Unix(), now.Unix(), userID)
	if err != nil {
		return SessionToken{}, fmt.Errorf("create session: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return SessionToken{}, ErrInvalidSession
	}

	return SessionToken{
		Token:     base64.RawURLEncoding.EncodeToString(rawToken),
		ExpiresAt: expiresAt,
		UserID:    userID,
	}, nil
}

func (service *AuthService) AuthenticateSession(ctx context.Context, token, audienceHost string) (User, error) {
	digest, err := sessionDigest(token)
	if err != nil {
		return User{}, ErrInvalidSession
	}
	audienceHost, err = normalizeAudienceHost(audienceHost)
	if err != nil {
		return User{}, ErrInvalidSession
	}

	var user User
	err = service.db.QueryRowContext(ctx, `
		SELECT u.id, u.email, u.display_name, u.email_verified_at, u.created_at, u.updated_at
		FROM sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.token_digest = ?
		  AND s.audience_host = ?
		  AND s.revoked_at IS NULL
		  AND s.expires_at > ?
		  AND u.status = 'active'
	`, digest, audienceHost, service.now().UTC().Unix()).Scan(
		&user.ID,
		&user.Email,
		&user.DisplayName,
		&user.EmailVerifiedAt,
		&user.CreatedAt,
		&user.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrInvalidSession
	}
	if err != nil {
		return User{}, fmt.Errorf("authenticate session: %w", err)
	}
	return user, nil
}

func (service *AuthService) RevokeSession(ctx context.Context, token string) error {
	digest, err := sessionDigest(token)
	if err != nil {
		return ErrInvalidSession
	}
	if _, err := service.db.ExecContext(ctx, `
		UPDATE sessions
		SET revoked_at = COALESCE(revoked_at, ?)
		WHERE token_digest = ?
	`, service.now().UTC().Unix(), digest); err != nil {
		return fmt.Errorf("revoke session: %w", err)
	}
	return nil
}

func sessionDigest(token string) ([]byte, error) {
	rawToken, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(rawToken) != 32 {
		return nil, ErrInvalidSession
	}
	digest := sha256.Sum256(rawToken)
	return digest[:], nil
}

func normalizeAudienceHost(value string) (string, error) {
	value = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	if value == "" || len(value) > 253 || strings.ContainsAny(value, "/:@") {
		return "", errors.New("session audience must be a valid hostname without a port")
	}
	for _, label := range strings.Split(value, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("session audience must be a valid hostname without a port")
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
				return "", errors.New("session audience must be a valid hostname without a port")
			}
		}
	}
	return value, nil
}

func isDuplicateKey(err error) bool {
	var mysqlError *mysql.MySQLError
	return errors.As(err, &mysqlError) && mysqlError.Number == 1062
}
