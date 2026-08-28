package identity

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func TestEmailVerificationTokensAreHashedExpiringAndSingleUse(t *testing.T) {
	currentTime := time.Now().UTC().Truncate(time.Second)
	repository := testRepository(t)
	service := testAuthServiceWithDB(t, repository.db, func() time.Time { return currentTime })
	user := registerLifecycleUser(t, service)

	first, err := service.IssueEmailVerification(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("issue first verification: %v", err)
	}
	var storedDigest []byte
	if err := repository.db.QueryRow(`SELECT token_digest FROM email_verification_tokens WHERE user_id = ? AND revoked_at IS NULL`, user.ID).Scan(&storedDigest); err != nil {
		t.Fatalf("read verification digest: %v", err)
	}
	expectedDigest, _ := identityTokenDigest(first.Token)
	if string(storedDigest) != string(expectedDigest) || strings.Contains(string(storedDigest), first.Token) {
		t.Fatal("expected only the verification token digest at rest")
	}

	second, err := service.IssueEmailVerification(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("replace verification: %v", err)
	}
	if err := service.VerifyEmail(context.Background(), first.Token); !errors.Is(err, ErrInvalidIdentityToken) {
		t.Fatalf("expected replaced token rejection, got %v", err)
	}
	if err := service.VerifyEmail(context.Background(), second.Token); err != nil {
		t.Fatalf("verify email: %v", err)
	}
	if err := service.VerifyEmail(context.Background(), second.Token); !errors.Is(err, ErrInvalidIdentityToken) {
		t.Fatalf("expected consumed token rejection, got %v", err)
	}
	var verifiedAt sql.NullString
	if err := repository.db.QueryRow(`SELECT email_verified_at FROM users WHERE id = ?`, user.ID).Scan(&verifiedAt); err != nil || !verifiedAt.Valid {
		t.Fatalf("expected verified user, value=%v error=%v", verifiedAt, err)
	}

	other := registerLifecycleUserWithEmail(t, service, "other@example.com")
	expiring, err := service.IssueEmailVerification(context.Background(), other.ID)
	if err != nil {
		t.Fatalf("issue expiring verification: %v", err)
	}
	currentTime = currentTime.Add(25 * time.Hour)
	if err := service.VerifyEmail(context.Background(), expiring.Token); !errors.Is(err, ErrInvalidIdentityToken) {
		t.Fatalf("expected expired token rejection, got %v", err)
	}
}

func TestEmailVerificationConcurrentConsumptionIsSingleUse(t *testing.T) {
	currentTime := time.Now().UTC().Truncate(time.Second)
	service := testAuthService(t, func() time.Time { return currentTime })
	user := registerLifecycleUser(t, service)
	token, err := service.IssueEmailVerification(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("issue verification: %v", err)
	}

	start := make(chan struct{})
	results := make(chan error, 2)
	var workers sync.WaitGroup
	for range 2 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			results <- service.VerifyEmail(context.Background(), token.Token)
		}()
	}
	close(start)
	workers.Wait()
	close(results)

	var succeeded, rejected int
	for err := range results {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrInvalidIdentityToken):
			rejected++
		default:
			t.Fatalf("unexpected verification result: %v", err)
		}
	}
	if succeeded != 1 || rejected != 1 {
		t.Fatalf("expected one success and one rejection, got success=%d rejected=%d", succeeded, rejected)
	}
}

func TestPasswordResetChangesPasswordRevokesSessionsAndHidesUnknownUsers(t *testing.T) {
	currentTime := time.Now().UTC().Truncate(time.Second)
	service := testAuthService(t, func() time.Time { return currentTime })
	user := registerLifecycleUser(t, service)
	session, err := service.StartSession(context.Background(), user.ID, "app.example.com")
	if err != nil {
		t.Fatalf("start session: %v", err)
	}

	unknown, err := service.IssuePasswordReset(context.Background(), "missing@example.com")
	if err != nil || unknown.Token != "" {
		t.Fatalf("expected generic unknown-user result, token=%q error=%v", unknown.Token, err)
	}
	reset, err := service.IssuePasswordReset(context.Background(), user.Email)
	if err != nil {
		t.Fatalf("issue password reset: %v", err)
	}
	if err := service.ResetPassword(context.Background(), reset.Token, "a new correct horse battery staple"); err != nil {
		t.Fatalf("reset password: %v", err)
	}
	if _, err := service.Authenticate(context.Background(), user.Email, "correct horse battery staple"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected old password rejection, got %v", err)
	}
	if _, err := service.Authenticate(context.Background(), user.Email, "a new correct horse battery staple"); err != nil {
		t.Fatalf("authenticate new password: %v", err)
	}
	if _, err := service.AuthenticateSession(context.Background(), session.Token, "app.example.com"); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("expected reset session revocation, got %v", err)
	}
	if err := service.ResetPassword(context.Background(), reset.Token, "another sufficiently long password"); !errors.Is(err, ErrInvalidIdentityToken) {
		t.Fatalf("expected reset token reuse rejection, got %v", err)
	}
}

func TestMFAEnrollmentEncryptsSecretAndRequiresTOTPOrRecoveryCode(t *testing.T) {
	currentTime := time.Now().UTC().Truncate(30 * time.Second)
	repository := testRepository(t)
	service := testAuthServiceWithDB(t, repository.db, func() time.Time { return currentTime })
	user := registerLifecycleUser(t, service)

	if _, err := service.BeginMFAEnrollment(context.Background(), user.ID, "wrong password"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected current-password check, got %v", err)
	}
	enrollment, err := service.BeginMFAEnrollment(context.Background(), user.ID, "correct horse battery staple")
	if err != nil {
		t.Fatalf("begin MFA enrollment: %v", err)
	}
	var encryptedSecret []byte
	if err := repository.db.QueryRow(`SELECT encrypted_secret FROM mfa_methods WHERE user_id = ?`, user.ID).Scan(&encryptedSecret); err != nil {
		t.Fatalf("read encrypted MFA secret: %v", err)
	}
	if strings.Contains(string(encryptedSecret), enrollment.Secret) {
		t.Fatal("MFA secret must be encrypted at rest")
	}
	code, err := totp.GenerateCode(enrollment.Secret, currentTime)
	if err != nil {
		t.Fatalf("generate confirmation code: %v", err)
	}
	recoveryCodes, err := service.ConfirmMFAEnrollment(context.Background(), user.ID, code)
	if err != nil || len(recoveryCodes) != 8 {
		t.Fatalf("confirm MFA enrollment: codes=%d error=%v", len(recoveryCodes), err)
	}
	if _, err := service.BeginMFAEnrollment(context.Background(), user.ID, "correct horse battery staple"); !errors.Is(err, ErrMFAAlreadyEnabled) {
		t.Fatalf("expected confirmed enrollment protection, got %v", err)
	}
	if _, err := service.AuthenticateWithMFA(context.Background(), user.Email, "correct horse battery staple", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected second factor requirement, got %v", err)
	}
	if _, err := service.AuthenticateWithMFA(context.Background(), user.Email, "correct horse battery staple", code); err != nil {
		t.Fatalf("authenticate with TOTP: %v", err)
	}
	if _, err := service.AuthenticateWithMFA(context.Background(), user.Email, "correct horse battery staple", code); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected TOTP replay rejection, got %v", err)
	}
	if _, err := service.AuthenticateWithMFA(context.Background(), user.Email, "correct horse battery staple", recoveryCodes[0]); err != nil {
		t.Fatalf("authenticate with recovery code: %v", err)
	}
	if _, err := service.AuthenticateWithMFA(context.Background(), user.Email, "correct horse battery staple", recoveryCodes[0]); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected recovery code reuse rejection, got %v", err)
	}

	normalized := normalizeRecoveryCode(recoveryCodes[1])
	digest := sha256.Sum256([]byte(normalized))
	var stored int
	if err := repository.db.QueryRow(`SELECT COUNT(*) FROM mfa_recovery_codes WHERE code_digest = ? AND used_at IS NULL`, digest[:]).Scan(&stored); err != nil || stored != 1 {
		t.Fatalf("expected hashed unused recovery code, count=%d error=%v", stored, err)
	}
}

func TestMFAConcurrentTOTPReplayAllowsOneUse(t *testing.T) {
	currentTime := time.Now().UTC().Truncate(30 * time.Second)
	service := testAuthService(t, func() time.Time { return currentTime })
	user := registerLifecycleUser(t, service)
	enrollment, err := service.BeginMFAEnrollment(context.Background(), user.ID, "correct horse battery staple")
	if err != nil {
		t.Fatalf("begin MFA enrollment: %v", err)
	}
	code, err := totp.GenerateCode(enrollment.Secret, currentTime)
	if err != nil {
		t.Fatalf("generate confirmation code: %v", err)
	}
	if _, err := service.ConfirmMFAEnrollment(context.Background(), user.ID, code); err != nil {
		t.Fatalf("confirm MFA enrollment: %v", err)
	}

	start := make(chan struct{})
	results := make(chan error, 2)
	var workers sync.WaitGroup
	for range 2 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			results <- service.VerifySecondFactor(context.Background(), user.ID, code)
		}()
	}
	close(start)
	workers.Wait()
	close(results)

	var succeeded, rejected int
	for err := range results {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrInvalidCredentials):
			rejected++
		default:
			t.Fatalf("unexpected TOTP result: %v", err)
		}
	}
	if succeeded != 1 || rejected != 1 {
		t.Fatalf("expected one TOTP success and one rejection, got success=%d rejected=%d", succeeded, rejected)
	}
}

func registerLifecycleUser(t *testing.T, service *AuthService) User {
	t.Helper()
	return registerLifecycleUserWithEmail(t, service, "owner@example.com")
}

func registerLifecycleUserWithEmail(t *testing.T, service *AuthService, email string) User {
	t.Helper()
	user, err := service.Register(context.Background(), RegistrationInput{
		Email:       email,
		DisplayName: "Owner",
		Password:    "correct horse battery staple",
	})
	if err != nil {
		t.Fatalf("register lifecycle user: %v", err)
	}
	return user
}
