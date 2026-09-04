package identity

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRegisterAndAuthenticatePassword(t *testing.T) {
	service := testAuthService(t, nil)
	registered, err := service.Register(context.Background(), RegistrationInput{
		Email:       "Owner@Example.com",
		DisplayName: "Owner",
		Password:    "correct horse battery staple",
	})
	if err != nil {
		t.Fatalf("register user: %v", err)
	}

	authenticated, err := service.Authenticate(context.Background(), "owner@example.com", "correct horse battery staple")
	if err != nil {
		t.Fatalf("authenticate user: %v", err)
	}
	if authenticated.ID != registered.ID {
		t.Fatalf("expected user %q, got %q", registered.ID, authenticated.ID)
	}
	if _, err := service.Authenticate(context.Background(), "owner@example.com", "wrong password"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected invalid credentials, got %v", err)
	}
	if _, err := service.Authenticate(context.Background(), "missing@example.com", "wrong password"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected generic invalid credentials for unknown email, got %v", err)
	}
	if _, err := service.Register(context.Background(), RegistrationInput{
		Email:       "OWNER@example.com",
		DisplayName: "Other Owner",
		Password:    "another long password",
	}); !errors.Is(err, ErrEmailUnavailable) {
		t.Fatalf("expected unavailable email, got %v", err)
	}
}

func TestRegisterStoresArgon2idHashWithoutPassword(t *testing.T) {
	repository := testRepository(t)
	service := testAuthServiceWithDB(t, repository.db, nil)
	password := "a private passphrase"
	user, err := service.Register(context.Background(), RegistrationInput{
		Email:       "owner@example.com",
		DisplayName: "Owner",
		Password:    password,
	})
	if err != nil {
		t.Fatalf("register user: %v", err)
	}

	var passwordHash string
	if err := repository.db.QueryRow(`SELECT password_hash FROM password_credentials WHERE user_id = ?`, user.ID).Scan(&passwordHash); err != nil {
		t.Fatalf("read password hash: %v", err)
	}
	if !strings.HasPrefix(passwordHash, "$argon2id$") {
		t.Fatalf("expected Argon2id hash, got %q", passwordHash)
	}
	if strings.Contains(passwordHash, password) {
		t.Fatal("password hash must not contain the password")
	}
}

func TestSessionIsHostScopedExpiringAndRevocable(t *testing.T) {
	currentTime := time.Now().UTC()
	service := testAuthService(t, func() time.Time { return currentTime })
	user, err := service.Register(context.Background(), RegistrationInput{
		Email:       "owner@example.com",
		DisplayName: "Owner",
		Password:    "correct horse battery staple",
	})
	if err != nil {
		t.Fatalf("register user: %v", err)
	}
	session, err := service.StartSession(context.Background(), user.ID, "App.Example.com.")
	if err != nil {
		t.Fatalf("start session: %v", err)
	}
	if len(session.Token) != 43 {
		t.Fatalf("expected 256-bit token, got length %d", len(session.Token))
	}

	resolved, err := service.AuthenticateSession(context.Background(), session.Token, "app.example.com")
	if err != nil || resolved.ID != user.ID {
		t.Fatalf("authenticate session: user=%q error=%v", resolved.ID, err)
	}
	if _, err := service.AuthenticateSession(context.Background(), session.Token, "other.example.com"); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("expected host mismatch to reject session, got %v", err)
	}

	if err := service.RevokeSession(context.Background(), session.Token); err != nil {
		t.Fatalf("revoke session: %v", err)
	}
	if _, err := service.AuthenticateSession(context.Background(), session.Token, "app.example.com"); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("expected revoked session to be rejected, got %v", err)
	}

	secondSession, err := service.StartSession(context.Background(), user.ID, "app.example.com")
	if err != nil {
		t.Fatalf("start expiring session: %v", err)
	}
	currentTime = currentTime.Add(13 * time.Hour)
	if _, err := service.AuthenticateSession(context.Background(), secondSession.Token, "app.example.com"); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("expected expired session to be rejected, got %v", err)
	}
}

func TestSuspendedUserCannotAuthenticateOrUseSession(t *testing.T) {
	service := testAuthService(t, nil)
	user, err := service.Register(context.Background(), RegistrationInput{
		Email: "suspended@example.com", DisplayName: "Suspended User", Password: "correct horse battery staple",
	})
	if err != nil {
		t.Fatalf("register user: %v", err)
	}
	session, err := service.StartSession(context.Background(), user.ID, "app.example.com")
	if err != nil {
		t.Fatalf("start session: %v", err)
	}
	if _, err := service.db.Exec(`
		UPDATE users SET status = 'suspended', suspended_at = '2026-09-04T00:00:00.000000Z',
		       suspension_reason = 'Test suspension', version = version + 1
		WHERE id = ?
	`, user.ID); err != nil {
		t.Fatalf("suspend user: %v", err)
	}
	if _, err := service.Authenticate(context.Background(), user.Email, "correct horse battery staple"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected suspended credential rejection, got %v", err)
	}
	if _, err := service.AuthenticateSession(context.Background(), session.Token, "app.example.com"); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("expected suspended session rejection, got %v", err)
	}
	if _, err := service.StartSession(context.Background(), user.ID, "app.example.com"); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("expected suspended session creation rejection, got %v", err)
	}
}

func TestRegisterRejectsShortPassword(t *testing.T) {
	service := testAuthService(t, nil)
	if _, err := service.Register(context.Background(), RegistrationInput{
		Email:       "owner@example.com",
		DisplayName: "Owner",
		Password:    "too short",
	}); err == nil {
		t.Fatal("expected short password to be rejected")
	}
}

func TestVerifyPasswordRejectsExcessiveArgon2Parameters(t *testing.T) {
	encoded := "$argon2id$v=19$m=1048576,t=100,p=16$MDEyMzQ1Njc4OWFiY2RlZg$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"
	if verifyPassword("correct horse battery staple", encoded) {
		t.Fatal("expected excessive Argon2 parameters to be rejected")
	}
}

func testAuthService(t *testing.T, now func() time.Time) *AuthService {
	t.Helper()
	repository := testRepository(t)
	return testAuthServiceWithDB(t, repository.db, now)
}

func testAuthServiceWithDB(t *testing.T, db *sql.DB, now func() time.Time) *AuthService {
	t.Helper()
	if now == nil {
		now = time.Now
	}
	service, err := newAuthService(db, authOptions{
		passwordParams: passwordParams{
			memory:      8 * 1024,
			iterations:  1,
			parallelism: 1,
			saltLength:  16,
			keyLength:   32,
		},
		sessionTTL: 12 * time.Hour,
		random:     rand.Reader,
		now:        now,
	})
	if err != nil {
		t.Fatalf("create authentication service: %v", err)
	}
	return service
}
