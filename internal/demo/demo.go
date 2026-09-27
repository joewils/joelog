package demo

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/auditlog"
	"github.com/joewils/joeffl/internal/documents"
	"github.com/joewils/joeffl/internal/identity"
	"github.com/joewils/joeffl/internal/platform/database"
)

const (
	ResetInterval    = 12 * time.Hour
	staleClaimAfter  = 10 * time.Minute
	ownerDisplayName = "Aubergine Demo"
	inspectorEmail   = "demo-inspector@demo.invalid"
	inspectorName    = "Demo Inspector"
)

var ErrNotDue = errors.New("demo reset is not due or is already running")

type Options struct {
	OwnerEmail    string
	OwnerPassword string
	Objects       documents.ObjectStore
	Logger        *slog.Logger
}

type Service struct {
	manager       *database.MariaDBManager
	auth          *identity.AuthService
	objects       documents.ObjectStore
	ownerEmail    string
	ownerPassword string
	logger        *slog.Logger
	now           func() time.Time
}

type CollectionSummary struct {
	OrganizationID string `json:"organization_id"`
	Name           string `json:"name"`
	Firearms       int    `json:"firearms"`
	Disposed       int    `json:"disposed"`
	Locations      int    `json:"locations"`
	Documents      int    `json:"documents"`
	Reports        int    `json:"reports"`
	Audits         int    `json:"audits"`
}

type Result struct {
	Generation  int64               `json:"generation"`
	OwnerEmail  string              `json:"owner_email"`
	SeededAt    string              `json:"seeded_at"`
	Created     bool                `json:"created"`
	Collections []CollectionSummary `json:"collections"`
}

type state struct {
	generation     int64
	personalID     sql.NullString
	familyID       sql.NullString
	seededAt       sql.NullString
	resetStartedAt sql.NullString
}

func NewService(manager *database.MariaDBManager, auth *identity.AuthService, options Options) (*Service, error) {
	if manager == nil || auth == nil {
		return nil, errors.New("demo service requires a database manager and authentication service")
	}
	if options.Objects == nil {
		return nil, errors.New("demo service requires an object store")
	}
	email := strings.ToLower(strings.TrimSpace(options.OwnerEmail))
	if email == "" {
		return nil, errors.New("demo owner email is required")
	}
	logger := options.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		manager: manager, auth: auth, objects: options.Objects,
		ownerEmail: email, ownerPassword: options.OwnerPassword,
		logger: logger, now: time.Now,
	}, nil
}

// Seed creates the demo owner and collections when they do not exist yet.
func (service *Service) Seed(ctx context.Context) (Result, error) {
	if service.ownerPassword == "" {
		return Result{}, errors.New("demo owner password is required to seed")
	}
	owner, err := service.ensureOwner(ctx)
	if err != nil {
		return Result{}, err
	}
	current, err := service.loadState(ctx, service.manager.Control())
	if err != nil {
		return Result{}, err
	}
	if current.personalID.Valid && current.familyID.Valid {
		active, err := service.collectionsActive(ctx, current)
		if err != nil {
			return Result{}, err
		}
		if active {
			return service.summary(ctx, current, false)
		}
	}
	return service.rotate(ctx, owner, true)
}

// Reset replaces the demo collections. Without force it only runs when the
// current collections are older than ResetInterval.
func (service *Service) Reset(ctx context.Context, force bool) (Result, error) {
	owner, err := service.existingOwner(ctx)
	if err != nil {
		return Result{}, err
	}
	return service.rotate(ctx, owner, force)
}

// SeededAt reports when the current demo collections were created.
func (service *Service) SeededAt(ctx context.Context) (time.Time, bool, error) {
	current, err := service.loadState(ctx, service.manager.Control())
	if err != nil {
		return time.Time{}, false, err
	}
	if !current.seededAt.Valid {
		return time.Time{}, false, nil
	}
	seededAt, err := time.Parse(time.RFC3339Nano, current.seededAt.String)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("parse demo seeded time: %w", err)
	}
	return seededAt, true, nil
}

func (service *Service) rotate(ctx context.Context, owner identity.User, force bool) (Result, error) {
	claim, err := service.claim(ctx, force)
	if err != nil {
		return Result{}, err
	}
	inspector, err := service.ensureInspector(ctx)
	if err != nil {
		return Result{}, err
	}
	created := make(map[string]string, len(collectionSpecs))
	var createdIDs []string
	for _, spec := range collectionSpecs {
		organizationID, err := service.createCollection(ctx, spec, owner.ID, inspector.ID)
		if organizationID != "" {
			createdIDs = append(createdIDs, organizationID)
		}
		if err == nil {
			err = service.seedCollection(ctx, organizationID, spec, owner.ID, inspector.ID)
		}
		if err != nil {
			service.abandon(ctx, createdIDs, owner.ID)
			return Result{}, fmt.Errorf("build demo %s collection: %w", spec.key, err)
		}
		created[spec.key] = organizationID
	}
	if err := service.swap(ctx, claim, owner.ID, created); err != nil {
		service.abandon(ctx, createdIDs, owner.ID)
		return Result{}, err
	}
	current, err := service.loadState(ctx, service.manager.Control())
	if err != nil {
		return Result{}, err
	}
	return service.summary(ctx, current, true)
}

func (service *Service) claim(ctx context.Context, force bool) (string, error) {
	now := service.now().UTC()
	token := uuid.NewString()
	result, err := service.manager.Control().ExecContext(ctx, `
		UPDATE demo_state
		SET reset_started_at = ?, reset_claim = ?
		WHERE id = 1
		  AND (reset_started_at IS NULL OR reset_started_at < ?)
		  AND (? OR seeded_at IS NULL OR seeded_at < ?)
	`, formatTime(now), token, formatTime(now.Add(-staleClaimAfter)), force, formatTime(now.Add(-ResetInterval)))
	if err != nil {
		return "", fmt.Errorf("claim demo reset: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return "", fmt.Errorf("confirm demo reset claim: %w", err)
	}
	if affected != 1 {
		return "", ErrNotDue
	}
	return token, nil
}

func (service *Service) swap(ctx context.Context, claim, ownerID string, created map[string]string) error {
	tx, err := service.manager.Control().BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin demo swap: %w", err)
	}
	defer tx.Rollback()
	var previous = map[string]sql.NullString{}
	var personal, family, currentClaim sql.NullString
	if err := tx.QueryRowContext(ctx, `
		SELECT personal_organization_id, family_organization_id, reset_claim
		FROM demo_state
		WHERE id = 1
		FOR UPDATE
	`).Scan(&personal, &family, &currentClaim); err != nil {
		return fmt.Errorf("lock demo state: %w", err)
	}
	if !currentClaim.Valid || currentClaim.String != claim {
		return errors.New("demo reset claim was lost")
	}
	previous["personal"], previous["family"] = personal, family
	now := service.now().UTC()
	timestamp := formatTime(now)
	for _, spec := range collectionSpecs {
		old := previous[spec.key]
		newID := created[spec.key]
		var carried int64
		if old.Valid {
			result, err := tx.ExecContext(ctx, `
				INSERT INTO memberships (organization_id, user_id, role, auto_shared, created_at, updated_at)
				SELECT ?, previous.user_id, 'collaborator', 1, ?, ?
				FROM memberships AS previous
				WHERE previous.organization_id = ? AND previous.auto_shared = 1
				ON DUPLICATE KEY UPDATE auto_shared = memberships.auto_shared
			`, newID, timestamp, timestamp, old.String)
			if err != nil {
				return fmt.Errorf("carry over demo members: %w", err)
			}
			carried, _ = result.RowsAffected()
			if _, err := tx.ExecContext(ctx, `
				UPDATE organizations
				SET status = 'suspended', suspended_at = ?, suspended_by_user_id = ?,
				    suspension_reason = 'Replaced by demo reset', version = version + 1, updated_at = ?
				WHERE id = ? AND status = 'active'
			`, timestamp, ownerID, timestamp, old.String); err != nil {
				return fmt.Errorf("retire previous demo collection: %w", err)
			}
		}
		if err := auditlog.Append(ctx, tx, auditlog.Entry{
			OrganizationID: newID, ActorUserID: ownerID, Action: "demo.collection_activated",
			SubjectType: "organization", SubjectID: newID, OccurredAt: now,
			Payload: map[string]any{"previous_organization_id": old.String, "members_carried_over": carried},
		}); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE demo_state
		SET generation = generation + 1, personal_organization_id = ?, family_organization_id = ?,
		    seeded_at = ?, reset_started_at = NULL, reset_claim = NULL
		WHERE id = 1
	`, created["personal"], created["family"], timestamp); err != nil {
		return fmt.Errorf("record demo generation: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit demo swap: %w", err)
	}
	return nil
}

func (service *Service) abandon(ctx context.Context, organizationIDs []string, ownerID string) {
	ctx = context.WithoutCancel(ctx)
	timestamp := formatTime(service.now())
	for _, organizationID := range organizationIDs {
		if _, err := service.manager.Control().ExecContext(ctx, `
			UPDATE organizations
			SET status = 'suspended', suspended_at = ?, suspended_by_user_id = ?,
			    suspension_reason = 'Abandoned demo reset', version = version + 1, updated_at = ?
			WHERE id = ? AND status IN ('provisioning', 'active', 'failed')
		`, timestamp, ownerID, timestamp, organizationID); err != nil {
			service.logger.Error("abandon demo collection", "organization_id", organizationID, "error", err)
		}
	}
}

func (service *Service) ensureOwner(ctx context.Context) (identity.User, error) {
	repository := identity.NewRepository(service.manager.Control())
	user, err := repository.UserByEmail(ctx, service.ownerEmail)
	if errors.Is(err, identity.ErrUserNotFound) {
		user, err = service.auth.Register(ctx, identity.RegistrationInput{
			Email: service.ownerEmail, DisplayName: ownerDisplayName, Password: service.ownerPassword,
		})
		if err != nil {
			return identity.User{}, fmt.Errorf("register demo owner: %w", err)
		}
	} else if err != nil {
		return identity.User{}, fmt.Errorf("load demo owner: %w", err)
	} else if _, err := service.auth.Authenticate(ctx, service.ownerEmail, service.ownerPassword); err != nil {
		return identity.User{}, fmt.Errorf("demo owner %s exists with a different password", service.ownerEmail)
	}
	return service.verify(ctx, user)
}

func (service *Service) existingOwner(ctx context.Context) (identity.User, error) {
	user, err := identity.NewRepository(service.manager.Control()).UserByEmail(ctx, service.ownerEmail)
	if errors.Is(err, identity.ErrUserNotFound) {
		return identity.User{}, errors.New("demo owner does not exist; run seed-demo first")
	}
	if err != nil {
		return identity.User{}, fmt.Errorf("load demo owner: %w", err)
	}
	if !user.EmailVerifiedAt.Valid {
		return identity.User{}, errors.New("demo owner is not verified; run seed-demo first")
	}
	return user, nil
}

func (service *Service) ensureInspector(ctx context.Context) (identity.User, error) {
	user, err := identity.NewRepository(service.manager.Control()).UserByEmail(ctx, inspectorEmail)
	if errors.Is(err, identity.ErrUserNotFound) {
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return identity.User{}, fmt.Errorf("generate demo inspector password: %w", err)
		}
		user, err = service.auth.Register(ctx, identity.RegistrationInput{
			Email: inspectorEmail, DisplayName: inspectorName, Password: base64.RawURLEncoding.EncodeToString(secret),
		})
		if err != nil {
			return identity.User{}, fmt.Errorf("register demo inspector: %w", err)
		}
	} else if err != nil {
		return identity.User{}, fmt.Errorf("load demo inspector: %w", err)
	}
	return service.verify(ctx, user)
}

func (service *Service) verify(ctx context.Context, user identity.User) (identity.User, error) {
	if user.EmailVerifiedAt.Valid {
		return user, nil
	}
	token, err := service.auth.IssueEmailVerification(ctx, user.ID)
	if err != nil {
		return identity.User{}, fmt.Errorf("issue demo verification for %s: %w", user.Email, err)
	}
	if err := service.auth.VerifyEmail(ctx, token.Token); err != nil {
		return identity.User{}, fmt.Errorf("verify demo user %s: %w", user.Email, err)
	}
	user.EmailVerifiedAt = sql.NullString{String: formatTime(service.now()), Valid: true}
	return user, nil
}

type queryRower interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (service *Service) loadState(ctx context.Context, db queryRower) (state, error) {
	var current state
	err := db.QueryRowContext(ctx, `
		SELECT generation, personal_organization_id, family_organization_id, seeded_at, reset_started_at
		FROM demo_state
		WHERE id = 1
	`).Scan(&current.generation, &current.personalID, &current.familyID, &current.seededAt, &current.resetStartedAt)
	if err != nil {
		return state{}, fmt.Errorf("load demo state: %w", err)
	}
	return current, nil
}

func (service *Service) collectionsActive(ctx context.Context, current state) (bool, error) {
	var active int
	if err := service.manager.Control().QueryRowContext(ctx, `
		SELECT COUNT(*) FROM organizations WHERE id IN (?, ?) AND status = 'active'
	`, current.personalID.String, current.familyID.String).Scan(&active); err != nil {
		return false, fmt.Errorf("check demo collections: %w", err)
	}
	return active == 2, nil
}

func (service *Service) summary(ctx context.Context, current state, created bool) (Result, error) {
	result := Result{Generation: current.generation, OwnerEmail: service.ownerEmail, SeededAt: current.seededAt.String, Created: created}
	for _, spec := range collectionSpecs {
		organizationID := current.personalID.String
		if spec.key == "family" {
			organizationID = current.familyID.String
		}
		collection := CollectionSummary{OrganizationID: organizationID, Name: spec.displayName}
		if err := service.manager.Control().QueryRowContext(ctx, `
			SELECT
				(SELECT COUNT(*) FROM firearm_records WHERE organization_id = ?),
				(SELECT COUNT(*) FROM firearm_records WHERE organization_id = ? AND status = 'disposed'),
				(SELECT COUNT(*) FROM storage_locations WHERE organization_id = ?),
				(SELECT COUNT(*) FROM documents WHERE organization_id = ?),
				(SELECT COUNT(*) FROM report_runs WHERE organization_id = ?),
				(SELECT COUNT(*) FROM inventory_audits WHERE organization_id = ?)
		`, organizationID, organizationID, organizationID, organizationID, organizationID, organizationID).Scan(
			&collection.Firearms, &collection.Disposed, &collection.Locations,
			&collection.Documents, &collection.Reports, &collection.Audits,
		); err != nil {
			return Result{}, fmt.Errorf("summarize demo %s collection: %w", spec.key, err)
		}
		result.Collections = append(result.Collections, collection)
	}
	return result, nil
}

func formatTime(value time.Time) string {
	return value.UTC().Format("2006-01-02T15:04:05.000000Z")
}
