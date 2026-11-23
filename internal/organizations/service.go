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
	platformdb "github.com/joewils/joeffl/internal/platform/database"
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
	OwnerEmail  string
	Plan        entitlements.Plan
	PlanStatus  string
	PeriodEnd   string
	CreatedAt   string
	UpdatedAt   string
}

type OrganizationPage struct {
	Organizations []Organization
	Page          int
	PageSize      int
	TotalItems    int64
	TotalPages    int64
}

// Label distinguishes collections shared with the viewer by their owner's email.
func (organization Organization) Label() string {
	if organization.Role == string(RoleOwner) || organization.OwnerEmail == "" {
		return organization.DisplayName
	}
	return organization.DisplayName + " [" + organization.OwnerEmail + "]"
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

	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.db, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Organization{}, fmt.Errorf("begin organization transaction: %w", err)
	}
	defer rollback()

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
	if err := commit(); err != nil {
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
		       COALESCE((
		           SELECT u.email FROM memberships om
		           JOIN users u ON u.id = om.user_id
		           WHERE om.organization_id = o.id AND om.role = 'owner'
		           ORDER BY om.created_at, om.user_id LIMIT 1
		       ), ''),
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
			&organization.OwnerEmail,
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

// ListForUserPage returns a stable, bounded organization list for remote APIs.
func (service *Service) ListForUserPage(ctx context.Context, userID string, page, pageSize int) (OrganizationPage, error) {
	return service.listForUserPage(ctx, userID, nil, page, pageSize)
}

// ListForUserPageRestricted bounds both results and counts to the supplied
// grant-authorized organization IDs.
func (service *Service) ListForUserPageRestricted(ctx context.Context, userID string, organizationIDs []string, page, pageSize int) (OrganizationPage, error) {
	seen := make(map[string]struct{}, len(organizationIDs))
	canonicalIDs := make([]string, 0, len(organizationIDs))
	for _, organizationID := range organizationIDs {
		id, err := uuid.Parse(organizationID)
		if err != nil || id.String() != organizationID {
			return OrganizationPage{}, ErrForbidden
		}
		if _, ok := seen[organizationID]; !ok {
			seen[organizationID] = struct{}{}
			canonicalIDs = append(canonicalIDs, organizationID)
		}
	}
	if len(canonicalIDs) > 100 {
		return OrganizationPage{}, errors.New("at most 100 organization IDs may be queried")
	}
	if len(canonicalIDs) == 0 {
		if err := validateUserID(userID); err != nil {
			return OrganizationPage{}, err
		}
		if page == 0 {
			page = 1
		}
		if pageSize == 0 {
			pageSize = 25
		}
		if page < 1 || page > 100000 || pageSize < 1 || pageSize > 100 {
			return OrganizationPage{}, errors.New("organization page must be between 1 and 100000 and page size between 1 and 100")
		}
		return OrganizationPage{Organizations: []Organization{}, Page: page, PageSize: pageSize}, nil
	}
	return service.listForUserPage(ctx, userID, canonicalIDs, page, pageSize)
}

func (service *Service) listForUserPage(ctx context.Context, userID string, organizationIDs []string, page, pageSize int) (OrganizationPage, error) {
	if err := validateUserID(userID); err != nil {
		return OrganizationPage{}, err
	}
	if page == 0 {
		page = 1
	}
	if pageSize == 0 {
		pageSize = 25
	}
	if page < 1 || page > 100000 || pageSize < 1 || pageSize > 100 {
		return OrganizationPage{}, errors.New("organization page must be between 1 and 100000 and page size between 1 and 100")
	}

	filter := ""
	queryArgs := []any{userID}
	if len(organizationIDs) > 0 {
		placeholders := strings.TrimRight(strings.Repeat("?,", len(organizationIDs)), ",")
		filter = " AND o.id IN (" + placeholders + ")"
		for _, organizationID := range organizationIDs {
			queryArgs = append(queryArgs, organizationID)
		}
	}
	var totalItems int64
	countQuery := `
		SELECT COUNT(*)
		FROM organizations o
		JOIN memberships m ON m.organization_id = o.id
		JOIN organization_subscriptions subscriptions ON subscriptions.organization_id = o.id
		WHERE m.user_id = ? AND o.status = 'active'` + filter
	if err := service.db.QueryRowContext(ctx, countQuery, queryArgs...).Scan(&totalItems); err != nil {
		return OrganizationPage{}, fmt.Errorf("count user organizations: %w", err)
	}

	listQuery := `
		SELECT o.id, o.slug, o.display_name, o.time_zone, o.status, m.role,
		       COALESCE((
		           SELECT u.email FROM memberships om
		           JOIN users u ON u.id = om.user_id
		           WHERE om.organization_id = o.id AND om.role = 'owner'
		           ORDER BY om.created_at, om.user_id LIMIT 1
		       ), ''),
		       subscriptions.plan, subscriptions.status, COALESCE(subscriptions.current_period_end, ''),
		       o.created_at, o.updated_at
		FROM organizations o
		JOIN memberships m ON m.organization_id = o.id
		JOIN organization_subscriptions subscriptions ON subscriptions.organization_id = o.id
		WHERE m.user_id = ? AND o.status = 'active'` + filter + `
		ORDER BY o.display_name COLLATE utf8mb4_unicode_ci, o.id
		LIMIT ? OFFSET ?
	`
	listArgs := append(append([]any(nil), queryArgs...), pageSize, (page-1)*pageSize)
	rows, err := service.db.QueryContext(ctx, listQuery, listArgs...)
	if err != nil {
		return OrganizationPage{}, fmt.Errorf("list bounded user organizations: %w", err)
	}
	defer rows.Close()

	result := OrganizationPage{
		Organizations: make([]Organization, 0, pageSize),
		Page:          page,
		PageSize:      pageSize,
		TotalItems:    totalItems,
		TotalPages:    (totalItems + int64(pageSize) - 1) / int64(pageSize),
	}
	for rows.Next() {
		var organization Organization
		if err := rows.Scan(
			&organization.ID, &organization.Slug, &organization.DisplayName,
			&organization.TimeZone, &organization.Status, &organization.Role,
			&organization.OwnerEmail, &organization.Plan, &organization.PlanStatus,
			&organization.PeriodEnd, &organization.CreatedAt, &organization.UpdatedAt,
		); err != nil {
			return OrganizationPage{}, fmt.Errorf("scan bounded user organization: %w", err)
		}
		organization.Plan = entitlements.EffectivePlan(organization.Plan, organization.PlanStatus, organization.PeriodEnd, time.Now())
		result.Organizations = append(result.Organizations, organization)
	}
	if err := rows.Err(); err != nil {
		return OrganizationPage{}, fmt.Errorf("iterate bounded user organizations: %w", err)
	}
	return result, nil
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
		       COALESCE((
		           SELECT u.email FROM memberships om
		           JOIN users u ON u.id = om.user_id
		           WHERE om.organization_id = o.id AND om.role = 'owner'
		           ORDER BY om.created_at, om.user_id LIMIT 1
		       ), ''),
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
		&organization.OwnerEmail,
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
	result, err := platformdb.Executor(ctx, service.db).ExecContext(ctx, `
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
