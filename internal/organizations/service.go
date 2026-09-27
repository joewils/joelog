package organizations

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/entitlements"
)

type TenantProvisioner interface {
	ProvisionTenant(context.Context, string) error
}

type CreateInput struct {
	OwnerUserID string
	Slug        string
	DisplayName string
	TimeZone    string
}

type Organization struct {
	ID          string
	Slug        string
	DisplayName string
	TimeZone    string
	Status      string
	Role        string
	Plan        entitlements.Plan
	PlanStatus  string
	PeriodEnd   string
	CreatedAt   string
	UpdatedAt   string
}

type Service struct {
	db          *sql.DB
	provisioner TenantProvisioner
}

func NewService(db *sql.DB, provisioner TenantProvisioner) *Service {
	return &Service{db: db, provisioner: provisioner}
}

func (service *Service) Create(ctx context.Context, input CreateInput) (Organization, error) {
	if err := validateUserID(input.OwnerUserID); err != nil {
		return Organization{}, err
	}
	slug, err := normalizeSlug(input.Slug)
	if err != nil {
		return Organization{}, err
	}
	displayName := strings.TrimSpace(input.DisplayName)
	if displayName == "" || len(displayName) > 120 {
		return Organization{}, errors.New("organization name must be between 1 and 120 characters")
	}
	timeZone := strings.TrimSpace(input.TimeZone)
	if timeZone == "" {
		timeZone = "UTC"
	}
	if _, err := time.LoadLocation(timeZone); err != nil {
		return Organization{}, errors.New("organization time zone is invalid")
	}

	id, err := uuid.NewV7()
	if err != nil {
		return Organization{}, fmt.Errorf("generate organization ID: %w", err)
	}
	organization := Organization{
		ID:          id.String(),
		Slug:        slug,
		DisplayName: displayName,
		TimeZone:    timeZone,
		Status:      "provisioning",
		Role:        "owner",
	}
	now := formatDatabaseTime(time.Now())
	organization.CreatedAt = now
	organization.UpdatedAt = now

	tx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Organization{}, fmt.Errorf("begin organization transaction: %w", err)
	}
	defer tx.Rollback()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO organizations (id, slug, display_name, time_zone, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, 'provisioning', ?, ?)
	`, organization.ID, organization.Slug, organization.DisplayName, organization.TimeZone, organization.CreatedAt, organization.UpdatedAt)
	if err != nil {
		return Organization{}, fmt.Errorf("create organization: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO memberships (organization_id, user_id, role, created_at, updated_at)
		VALUES (?, ?, 'owner', ?, ?)
	`, organization.ID, input.OwnerUserID, now, now); err != nil {
		return Organization{}, fmt.Errorf("create owner membership: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Organization{}, fmt.Errorf("commit organization: %w", err)
	}

	if err := service.provisioner.ProvisionTenant(ctx, organization.ID); err != nil {
		_ = service.setStatus(ctx, organization.ID, "failed")
		organization.Status = "failed"
		return organization, fmt.Errorf("provision organization tenant: %w", err)
	}
	if err := service.setStatus(ctx, organization.ID, "active"); err != nil {
		return organization, err
	}
	organization.Status = "active"
	return organization, nil
}

func (service *Service) ListForUser(ctx context.Context, userID string) ([]Organization, error) {
	if err := validateUserID(userID); err != nil {
		return nil, err
	}

	rows, err := service.db.QueryContext(ctx, `
		SELECT o.id, o.slug, o.display_name, o.time_zone, o.status, m.role,
		       subscriptions.plan, subscriptions.status, COALESCE(subscriptions.current_period_end, ''),
		       o.created_at, o.updated_at
		FROM organizations o
		JOIN memberships m ON m.organization_id = o.id
		JOIN organization_subscriptions subscriptions ON subscriptions.organization_id = o.id
		WHERE m.user_id = ? AND o.status = 'active'
		ORDER BY o.display_name COLLATE utf8mb4_unicode_ci, o.id
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("list user organizations: %w", err)
	}
	defer rows.Close()

	var organizations []Organization
	for rows.Next() {
		var organization Organization
		if err := rows.Scan(
			&organization.ID,
			&organization.Slug,
			&organization.DisplayName,
			&organization.TimeZone,
			&organization.Status,
			&organization.Role,
			&organization.Plan,
			&organization.PlanStatus,
			&organization.PeriodEnd,
			&organization.CreatedAt,
			&organization.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan user organization: %w", err)
		}
		organization.Plan = entitlements.EffectivePlan(organization.Plan, organization.PlanStatus, organization.PeriodEnd, time.Now())
		if organization.Role != string(RoleOwner) && !entitlements.ForPlan(organization.Plan).CanCollaborate {
			continue
		}
		organizations = append(organizations, organization)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate user organizations: %w", err)
	}
	return organizations, nil
}

func (service *Service) ForUser(ctx context.Context, userID, organizationID string) (Organization, error) {
	if err := validateUserID(userID); err != nil {
		return Organization{}, err
	}
	if err := validateOrganizationID(organizationID); err != nil {
		return Organization{}, ErrForbidden
	}
	var organization Organization
	err := service.db.QueryRowContext(ctx, `
		SELECT o.id, o.slug, o.display_name, o.time_zone, o.status, m.role,
		       subscriptions.plan, subscriptions.status, COALESCE(subscriptions.current_period_end, ''),
		       o.created_at, o.updated_at
		FROM organizations o
		JOIN memberships m ON m.organization_id = o.id
		JOIN organization_subscriptions subscriptions ON subscriptions.organization_id = o.id
		WHERE o.id = ? AND m.user_id = ? AND o.status = 'active'
	`, organizationID, userID).Scan(
		&organization.ID,
		&organization.Slug,
		&organization.DisplayName,
		&organization.TimeZone,
		&organization.Status,
		&organization.Role,
		&organization.Plan,
		&organization.PlanStatus,
		&organization.PeriodEnd,
		&organization.CreatedAt,
		&organization.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Organization{}, ErrForbidden
	}
	if err != nil {
		return Organization{}, fmt.Errorf("load user organization: %w", err)
	}
	organization.Plan = entitlements.EffectivePlan(organization.Plan, organization.PlanStatus, organization.PeriodEnd, time.Now())
	if organization.Role != string(RoleOwner) && !entitlements.ForPlan(organization.Plan).CanCollaborate {
		return Organization{}, ErrForbidden
	}
	return organization, nil
}

// HasRetiredMembership reports whether the user belongs to the organization
// but it has been suspended.
func (service *Service) HasRetiredMembership(ctx context.Context, userID, organizationID string) (bool, error) {
	if err := validateUserID(userID); err != nil {
		return false, err
	}
	if err := validateOrganizationID(organizationID); err != nil {
		return false, nil
	}
	var retired int
	if err := service.db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM memberships m
			JOIN organizations o ON o.id = m.organization_id
			WHERE m.organization_id = ? AND m.user_id = ? AND o.status = 'suspended'
		)
	`, organizationID, userID).Scan(&retired); err != nil {
		return false, fmt.Errorf("check retired membership: %w", err)
	}
	return retired == 1, nil
}

func (service *Service) setStatus(ctx context.Context, organizationID, status string) error {
	result, err := service.db.ExecContext(ctx, `
		UPDATE organizations
		SET status = ?, updated_at = ?
		WHERE id = ?
	`, status, formatDatabaseTime(time.Now()), organizationID)
	if err != nil {
		return fmt.Errorf("set organization status: %w", err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read organization status update: %w", err)
	}
	if rowsAffected != 1 {
		return errors.New("organization status update affected no rows")
	}
	return nil
}

func formatDatabaseTime(value time.Time) string {
	return value.UTC().Format("2006-01-02T15:04:05.000000Z")
}

func normalizeSlug(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if len(value) < 3 || len(value) > 63 {
		return "", errors.New("organization slug must be between 3 and 63 characters")
	}
	if value[0] == '-' || value[len(value)-1] == '-' || strings.Contains(value, "--") {
		return "", errors.New("organization slug must not start, end, or repeat hyphens")
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
			return "", errors.New("organization slug must contain only lowercase letters, numbers, and hyphens")
		}
	}
	return value, nil
}

func validateUserID(value string) error {
	parsed, err := uuid.Parse(value)
	if err != nil || parsed.String() != value {
		return errors.New("user ID must be a canonical UUID")
	}
	return nil
}
