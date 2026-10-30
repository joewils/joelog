package identity

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"github.com/google/uuid"
)

var ErrUserNotFound = errors.New("user not found")

type User struct {
	ID              string
	Email           string
	DisplayName     string
	EmailVerifiedAt sql.NullString
	CreatedAt       string
	UpdatedAt       string
}

type CreateUserInput struct {
	Email       string
	DisplayName string
}

type Repository struct {
	db *sql.DB
}

type SecurityStatus struct {
	DisplayName   string
	EmailVerified bool
	MFAEnabled    bool
}

func (repository *Repository) SecurityStatus(ctx context.Context, userID string) (SecurityStatus, error) {
	if err := validateIdentityUserID(userID); err != nil {
		return SecurityStatus{}, err
	}
	var status SecurityStatus
	err := repository.db.QueryRowContext(ctx, `
		SELECT display_name, email_verified_at IS NOT NULL,
		    EXISTS (SELECT 1 FROM mfa_methods WHERE user_id = u.id AND confirmed_at IS NOT NULL)
		FROM users u WHERE id = ? AND status = 'active'
	`, userID).Scan(&status.DisplayName, &status.EmailVerified, &status.MFAEnabled)
	if errors.Is(err, sql.ErrNoRows) {
		return SecurityStatus{}, ErrUserNotFound
	}
	if err != nil {
		return SecurityStatus{}, fmt.Errorf("load account security status: %w", err)
	}
	return status, nil
}

func NewRepository(db *sql.DB) *Repository {
	return &Repository{db: db}
}

func (repository *Repository) CreateUser(ctx context.Context, input CreateUserInput) (User, error) {
	email, err := normalizeEmail(input.Email)
	if err != nil {
		return User{}, err
	}
	displayName, err := normalizeDisplayName(input.DisplayName)
	if err != nil {
		return User{}, err
	}

	id, err := uuid.NewV7()
	if err != nil {
		return User{}, fmt.Errorf("generate user ID: %w", err)
	}

	now := formatDatabaseTime(time.Now())
	user := User{
		ID:          id.String(),
		Email:       email,
		DisplayName: displayName,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	_, err = repository.db.ExecContext(ctx, `
		INSERT INTO users (id, email, display_name, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)
	`, user.ID, user.Email, user.DisplayName, user.CreatedAt, user.UpdatedAt)
	if err != nil {
		return User{}, fmt.Errorf("create user: %w", err)
	}
	return user, nil
}

func (repository *Repository) UserByEmail(ctx context.Context, email string) (User, error) {
	normalizedEmail, err := normalizeEmail(email)
	if err != nil {
		return User{}, err
	}

	var user User
	err = repository.db.QueryRowContext(ctx, `
		SELECT id, email, display_name, email_verified_at, created_at, updated_at
		FROM users
		WHERE email = ?
	`, normalizedEmail).Scan(
		&user.ID,
		&user.Email,
		&user.DisplayName,
		&user.EmailVerifiedAt,
		&user.CreatedAt,
		&user.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrUserNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("find user by email: %w", err)
	}
	return user, nil
}

func formatDatabaseTime(value time.Time) string {
	return value.UTC().Format("2006-01-02T15:04:05.000000Z")
}

func normalizeEmail(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 254 {
		return "", errors.New("email must be between 1 and 254 characters")
	}
	address, err := mail.ParseAddress(value)
	if err != nil || !strings.EqualFold(address.Address, value) {
		return "", errors.New("email must be a valid address")
	}
	return strings.ToLower(address.Address), nil
}

func normalizeDisplayName(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 120 {
		return "", errors.New("display name must be between 1 and 120 characters")
	}
	return value, nil
}
