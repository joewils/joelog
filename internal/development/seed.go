package development

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/administration"
	"github.com/joewils/joeffl/internal/documents"
	"github.com/joewils/joeffl/internal/entitlements"
	"github.com/joewils/joeffl/internal/identity"
	"github.com/joewils/joeffl/internal/platform/database"
	"github.com/joewils/joeffl/internal/platform/storage"
)

const (
	developmentPassword = "LongP@ssw0rd"
	organizationSlug    = "test-organization"
)

// SeedOptions carries the dependencies the richer seed needs. Zero values are
// replaced with development-safe defaults so tests can pass SeedOptions{}.
type SeedOptions struct {
	Objects     documents.ObjectStore
	Form4473Key []byte
}

func (options SeedOptions) withDefaults() (SeedOptions, error) {
	if options.Objects == nil {
		dir, err := os.MkdirTemp("", "joeffl-seed-objects-")
		if err != nil {
			return SeedOptions{}, fmt.Errorf("create development object storage: %w", err)
		}
		store, err := storage.NewLocalStore(dir)
		if err != nil {
			return SeedOptions{}, fmt.Errorf("open development object storage: %w", err)
		}
		options.Objects = store
	}
	if len(options.Form4473Key) != 32 {
		key := sha256.Sum256([]byte("joeffl-development-only-form-4473-key"))
		options.Form4473Key = key[:]
	}
	return options, nil
}

type SeedResult struct {
	OrganizationID   string `json:"organization_id"`
	Organization     string `json:"organization"`
	AdminEmail       string `json:"admin_email"`
	Collaborator     string `json:"collaborator_email"`
	AdminMember      string `json:"admin_member_email"`
	GuestEmail       string `json:"guest_email"`
	InspectorEmail   string `json:"inspector_email"`
	PendingInvite    string `json:"pending_invite_email"`
	FirearmsCreated  int    `json:"firearms_created"`
	FirearmsTotal    int    `json:"firearms_total"`
	FirearmsDisposed int    `json:"firearms_disposed"`
	ContactsTotal    int    `json:"contacts_total"`
	LocationsTotal   int    `json:"locations_total"`
	DocumentsTotal   int    `json:"documents_total"`
	PossessionEvents int    `json:"possession_events"`
	Forms4473Total   int    `json:"forms_4473_total"`
	InspectorGrants  int    `json:"inspector_grants"`
	AuditsTotal      int    `json:"audits_total"`
}

// Seed builds a rich development demo organization. It is idempotent: a second
// run creates nothing new and returns the same identifiers.
func Seed(ctx context.Context, environment string, manager *database.MariaDBManager, options SeedOptions) (SeedResult, error) {
	if environment != "development" && environment != "test" {
		return SeedResult{}, errors.New("development seed is disabled outside development and test")
	}
	if manager == nil {
		return SeedResult{}, errors.New("database manager must not be nil")
	}
	options, err := options.withDefaults()
	if err != nil {
		return SeedResult{}, err
	}

	auth, err := identity.NewAuthService(manager.Control())
	if err != nil {
		return SeedResult{}, fmt.Errorf("create development authentication service: %w", err)
	}
	admin, err := ensureUser(ctx, manager.Control(), auth, "joe@joecode.com", "Joe Admin")
	if err != nil {
		return SeedResult{}, err
	}
	collaborator, err := ensureUser(ctx, manager.Control(), auth, "amy@joecode.com", "Amy Collaborator")
	if err != nil {
		return SeedResult{}, err
	}
	if err := ensureSuperuser(ctx, manager, auth, admin.ID); err != nil {
		return SeedResult{}, err
	}
	organizationID, err := ensureOrganization(ctx, manager, admin.ID, collaborator.ID)
	if err != nil {
		return SeedResult{}, err
	}

	inventory, err := buildInventory(ctx, manager, organizationID, admin.ID)
	if err != nil {
		return SeedResult{}, err
	}
	collaboration, err := ensureCollaborators(ctx, manager, auth, organizationID, admin.ID)
	if err != nil {
		return SeedResult{}, err
	}
	possessionEvents, err := ensurePossession(ctx, inventory)
	if err != nil {
		return SeedResult{}, err
	}
	disposed, err := ensureDispositions(ctx, inventory)
	if err != nil {
		return SeedResult{}, err
	}
	if err := ensureCorrection(ctx, inventory); err != nil {
		return SeedResult{}, err
	}
	documentsTotal, err := ensureDocuments(ctx, inventory, options.Objects, admin.ID)
	if err != nil {
		return SeedResult{}, err
	}
	formsTotal, err := ensureForms4473(ctx, inventory, options.Form4473Key, admin.ID)
	if err != nil {
		return SeedResult{}, err
	}
	grants, audits, err := ensureReports(ctx, inventory, admin.ID, collaboration.inspectorID)
	if err != nil {
		return SeedResult{}, err
	}

	return SeedResult{
		OrganizationID: organizationID, Organization: "Test Organization",
		AdminEmail: admin.Email, Collaborator: collaborator.Email,
		AdminMember: collaboration.adminEmail, GuestEmail: collaboration.guestEmail,
		InspectorEmail: collaboration.inspectorEmail, PendingInvite: collaboration.pendingEmail,
		FirearmsCreated: inventory.created, FirearmsTotal: inventory.total, FirearmsDisposed: disposed,
		ContactsTotal: len(inventory.contacts), LocationsTotal: len(inventory.locations),
		DocumentsTotal: documentsTotal, PossessionEvents: possessionEvents,
		Forms4473Total: formsTotal, InspectorGrants: grants, AuditsTotal: audits,
	}, nil
}

func ensureUser(ctx context.Context, db *sql.DB, auth *identity.AuthService, email, displayName string) (identity.User, error) {
	repository := identity.NewRepository(db)
	user, err := repository.UserByEmail(ctx, email)
	if errors.Is(err, identity.ErrUserNotFound) {
		user, err = auth.Register(ctx, identity.RegistrationInput{Email: email, DisplayName: displayName, Password: developmentPassword})
	} else if err == nil {
		if _, authErr := auth.Authenticate(ctx, email, developmentPassword); authErr != nil {
			return identity.User{}, fmt.Errorf("development user %s exists with a different password", email)
		}
	}
	if err != nil {
		return identity.User{}, fmt.Errorf("ensure development user %s: %w", email, err)
	}
	if !user.EmailVerifiedAt.Valid {
		token, err := auth.IssueEmailVerification(ctx, user.ID)
		if err != nil {
			return identity.User{}, fmt.Errorf("issue development verification for %s: %w", email, err)
		}
		if err := auth.VerifyEmail(ctx, token.Token); err != nil {
			return identity.User{}, fmt.Errorf("verify development user %s: %w", email, err)
		}
		user.EmailVerifiedAt = sql.NullString{String: formatTime(time.Now()), Valid: true}
	}
	return user, nil
}

func ensureSuperuser(ctx context.Context, manager *database.MariaDBManager, auth *identity.AuthService, userID string) error {
	service, err := administration.NewService(manager.Control(), auth, manager)
	if err != nil {
		return fmt.Errorf("create development administration service: %w", err)
	}
	grants, err := service.ListGrants(ctx)
	if err != nil {
		return fmt.Errorf("list development superuser grants: %w", err)
	}
	for _, grant := range grants {
		if grant.UserID == userID && !grant.RevokedAt.Valid {
			return nil
		}
	}
	if _, err := service.GrantSuperuser(ctx, userID, "", "Development seed operator", "development-seed"); err != nil {
		return fmt.Errorf("grant development superuser: %w", err)
	}
	return nil
}

func ensureOrganization(ctx context.Context, manager *database.MariaDBManager, adminID, collaboratorID string) (string, error) {
	var organizationID, status string
	err := manager.Control().QueryRowContext(ctx, `SELECT id, status FROM organizations WHERE slug = ?`, organizationSlug).Scan(&organizationID, &status)
	if errors.Is(err, sql.ErrNoRows) {
		generatedID, idErr := uuid.NewV7()
		if idErr != nil {
			return "", fmt.Errorf("generate development organization ID: %w", idErr)
		}
		organizationID = generatedID.String()
		_, err = manager.Control().ExecContext(ctx, `
			INSERT INTO organizations (id, slug, display_name, time_zone, status)
			VALUES (?, ?, 'Test Organization', 'UTC', 'provisioning')
		`, organizationID, organizationSlug)
	}
	if err != nil {
		return "", fmt.Errorf("ensure development organization: %w", err)
	}
	if status == "failed" {
		if _, err := manager.Control().ExecContext(ctx, `UPDATE organizations SET status = 'provisioning' WHERE id = ?`, organizationID); err != nil {
			return "", fmt.Errorf("retry development organization provisioning: %w", err)
		}
	}
	if err := manager.ProvisionOrganization(ctx, organizationID); err != nil {
		return "", fmt.Errorf("provision development organization: %w", err)
	}

	timestamp := formatTime(time.Now())
	tx, err := manager.Control().BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", fmt.Errorf("begin development membership setup: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `
		UPDATE organizations
		SET display_name = 'Test Organization', time_zone = 'UTC', status = 'active', updated_at = ?
		WHERE id = ?
	`, timestamp, organizationID); err != nil {
		return "", fmt.Errorf("activate development organization: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO user_subscriptions (user_id, plan, status, current_period_end, created_at, updated_at)
		VALUES (?, ?, 'active', NULL, ?, ?)
		ON DUPLICATE KEY UPDATE plan = VALUES(plan), status = 'active', current_period_end = NULL,
		                        version = version + 1, updated_at = VALUES(updated_at)
	`, adminID, entitlements.PlanCollectorPlus, timestamp, timestamp); err != nil {
		return "", fmt.Errorf("assign development owner plan: %w", err)
	}
	for _, membership := range []struct{ userID, role string }{{adminID, "owner"}, {collaboratorID, "collaborator"}} {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO memberships (organization_id, user_id, role, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?)
			ON DUPLICATE KEY UPDATE role = VALUES(role), updated_at = VALUES(updated_at)
		`, organizationID, membership.userID, membership.role, timestamp, timestamp); err != nil {
			return "", fmt.Errorf("ensure development %s membership: %w", membership.role, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit development membership setup: %w", err)
	}
	return organizationID, nil
}

func formatTime(value time.Time) string {
	return value.UTC().Format("2006-01-02T15:04:05.000000Z")
}
