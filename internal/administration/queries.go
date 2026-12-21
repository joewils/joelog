package administration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/joewils/joeffl/internal/entitlements"
)

type Dashboard struct {
	ActiveUsers            int64
	SuspendedUsers         int64
	ActiveOrganizations    int64
	SuspendedOrganizations int64
	FailedOrganizations    int64
	ActiveSuperusers       int64
	RecentEvents           []AuditEvent
}

type AuditEvent struct {
	ID             string
	ActorUserID    sql.NullString
	ActorName      sql.NullString
	Action         string
	SubjectType    string
	SubjectID      sql.NullString
	OrganizationID sql.NullString
	Reason         sql.NullString
	RequestID      sql.NullString
	OccurredAt     string
}

type UserSummary struct {
	ID                string
	Email             string
	DisplayName       string
	Status            string
	EmailVerified     bool
	MFAEnabled        bool
	ActiveSessions    int64
	OrganizationCount int64
	Plan              string
	PlanStatus        string
	CreatedAt         string
	UpdatedAt         string
	Version           int64
}

type Membership struct {
	OrganizationID     string
	OrganizationName   string
	OrganizationSlug   string
	OrganizationStatus string
	Role               string
	CreatedAt          string
}

type UserDetail struct {
	UserSummary
	SuspendedAt      sql.NullString
	SuspensionReason sql.NullString
	PlanPeriodEnd    string
	PlanVersion      int64
	Memberships      []Membership
	RecentEvents     []AuditEvent
}

type OrganizationSummary struct {
	ID                    string
	Slug                  string
	DisplayName           string
	TimeZone              string
	Status                string
	Plan                  string
	PlanStatus            string
	OwnerEmail            string
	MemberCount           int64
	LifetimeFirearmCount  int64
	DocumentBytes         int64
	ReservedDocumentBytes int64
	CreatedAt             string
	UpdatedAt             string
	Version               int64
}

type OrganizationDetail struct {
	OrganizationSummary
	SuspendedAt      sql.NullString
	SuspensionReason sql.NullString
	Members          []OrganizationMember
	RecentEvents     []AuditEvent
}

type OrganizationMember struct {
	UserID      string
	Email       string
	DisplayName string
	UserStatus  string
	Role        string
	CreatedAt   string
}

func (service *Service) Dashboard(ctx context.Context, actor Actor) (Dashboard, error) {
	if err := service.authorize(ctx, actor, CapabilityDashboardRead); err != nil {
		return Dashboard{}, err
	}
	var dashboard Dashboard
	if err := service.db.QueryRowContext(ctx, `
		SELECT
			(SELECT COUNT(*) FROM users WHERE status = 'active'),
			(SELECT COUNT(*) FROM users WHERE status = 'suspended'),
			(SELECT COUNT(*) FROM organizations WHERE status = 'active'),
			(SELECT COUNT(*) FROM organizations WHERE status = 'suspended'),
			(SELECT COUNT(*) FROM organizations WHERE status = 'failed'),
			(SELECT COUNT(*) FROM platform_admin_grants WHERE revoked_at IS NULL)
	`).Scan(&dashboard.ActiveUsers, &dashboard.SuspendedUsers, &dashboard.ActiveOrganizations,
		&dashboard.SuspendedOrganizations, &dashboard.FailedOrganizations, &dashboard.ActiveSuperusers); err != nil {
		return Dashboard{}, fmt.Errorf("load administration dashboard: %w", err)
	}
	events, err := service.auditEvents(ctx, "", "", 12)
	if err != nil {
		return Dashboard{}, err
	}
	dashboard.RecentEvents = events
	return dashboard, nil
}

func (service *Service) ListUsers(ctx context.Context, actor Actor, query, status, beforeCreatedAt, beforeID string, limit int) ([]UserSummary, error) {
	if err := service.authorize(ctx, actor, CapabilityUsersRead); err != nil {
		return nil, err
	}
	query = strings.TrimSpace(query)
	if len(query) > 320 {
		return nil, errors.New("user search must not exceed 320 characters")
	}
	if status != "" && status != "active" && status != "suspended" {
		return nil, errors.New("invalid user status filter")
	}
	limit = boundedLimit(limit)
	rows, err := service.db.QueryContext(ctx, `
		SELECT users.id, users.email, users.display_name, users.status,
		       users.email_verified_at IS NOT NULL,
		       EXISTS (SELECT 1 FROM mfa_methods WHERE user_id = users.id AND confirmed_at IS NOT NULL),
		       (SELECT COUNT(*) FROM sessions WHERE user_id = users.id AND revoked_at IS NULL AND expires_at > UNIX_TIMESTAMP()),
		       (SELECT COUNT(*) FROM memberships WHERE user_id = users.id),
		       COALESCE(subscriptions.plan, 'starter'), COALESCE(subscriptions.status, 'active'),
		       users.created_at, users.updated_at, users.version
		FROM users
		LEFT JOIN user_subscriptions subscriptions ON subscriptions.user_id = users.id
		WHERE (
			? = '' OR users.id = ? OR users.email = LOWER(?)
			OR LEFT(users.display_name, CHAR_LENGTH(?)) COLLATE utf8mb4_unicode_ci = ? COLLATE utf8mb4_unicode_ci
		)
		AND (? = '' OR users.status = ?)
		AND (? = '' OR users.created_at < ? OR (users.created_at = ? AND users.id < ?))
		ORDER BY users.created_at DESC, users.id DESC
		LIMIT ?
	`, query, query, query, query, query, status, status, beforeCreatedAt, beforeCreatedAt, beforeCreatedAt, beforeID, limit)
	if err != nil {
		return nil, fmt.Errorf("list administration users: %w", err)
	}
	defer rows.Close()
	var users []UserSummary
	for rows.Next() {
		var user UserSummary
		if err := rows.Scan(&user.ID, &user.Email, &user.DisplayName, &user.Status, &user.EmailVerified,
			&user.MFAEnabled, &user.ActiveSessions, &user.OrganizationCount, &user.Plan, &user.PlanStatus, &user.CreatedAt,
			&user.UpdatedAt, &user.Version); err != nil {
			return nil, fmt.Errorf("scan administration user: %w", err)
		}
		users = append(users, user)
	}
	return users, rows.Err()
}

func (service *Service) User(ctx context.Context, actor Actor, userID string) (UserDetail, error) {
	if err := service.authorize(ctx, actor, CapabilityUsersRead); err != nil {
		return UserDetail{}, err
	}
	if err := validateID(userID); err != nil {
		return UserDetail{}, ErrNotFound
	}
	var detail UserDetail
	err := service.db.QueryRowContext(ctx, `
		SELECT users.id, users.email, users.display_name, users.status,
		       users.email_verified_at IS NOT NULL,
		       EXISTS (SELECT 1 FROM mfa_methods WHERE user_id = users.id AND confirmed_at IS NOT NULL),
		       (SELECT COUNT(*) FROM sessions WHERE user_id = users.id AND revoked_at IS NULL AND expires_at > UNIX_TIMESTAMP()),
		       (SELECT COUNT(*) FROM memberships WHERE user_id = users.id),
		       COALESCE(subscriptions.plan, 'starter'), COALESCE(subscriptions.status, 'active'),
		       COALESCE(subscriptions.current_period_end, ''), COALESCE(subscriptions.version, 0),
		       users.created_at, users.updated_at, users.version, users.suspended_at, users.suspension_reason
		FROM users
		LEFT JOIN user_subscriptions subscriptions ON subscriptions.user_id = users.id
		WHERE users.id = ?
	`, userID).Scan(&detail.ID, &detail.Email, &detail.DisplayName, &detail.Status, &detail.EmailVerified,
		&detail.MFAEnabled, &detail.ActiveSessions, &detail.OrganizationCount, &detail.Plan, &detail.PlanStatus,
		&detail.PlanPeriodEnd, &detail.PlanVersion, &detail.CreatedAt,
		&detail.UpdatedAt, &detail.Version, &detail.SuspendedAt, &detail.SuspensionReason)
	if errors.Is(err, sql.ErrNoRows) {
		return UserDetail{}, ErrNotFound
	}
	if err != nil {
		return UserDetail{}, fmt.Errorf("load administration user: %w", err)
	}
	rows, err := service.db.QueryContext(ctx, `
		SELECT organizations.id, organizations.display_name, organizations.slug, organizations.status,
		       memberships.role, memberships.created_at
		FROM memberships
		JOIN organizations ON organizations.id = memberships.organization_id
		WHERE memberships.user_id = ?
		ORDER BY organizations.display_name COLLATE utf8mb4_unicode_ci, organizations.id
	`, userID)
	if err != nil {
		return UserDetail{}, fmt.Errorf("list administration user memberships: %w", err)
	}
	for rows.Next() {
		var membership Membership
		if err := rows.Scan(&membership.OrganizationID, &membership.OrganizationName, &membership.OrganizationSlug,
			&membership.OrganizationStatus, &membership.Role, &membership.CreatedAt); err != nil {
			rows.Close()
			return UserDetail{}, fmt.Errorf("scan administration user membership: %w", err)
		}
		detail.Memberships = append(detail.Memberships, membership)
	}
	if err := rows.Close(); err != nil {
		return UserDetail{}, err
	}
	detail.RecentEvents, err = service.auditEvents(ctx, "user", userID, 20)
	return detail, err
}

func (service *Service) ListOrganizations(ctx context.Context, actor Actor, query, status, beforeCreatedAt, beforeID string, limit int) ([]OrganizationSummary, error) {
	if err := service.authorize(ctx, actor, CapabilityOrganizationsRead); err != nil {
		return nil, err
	}
	query = strings.TrimSpace(query)
	if len(query) > 320 {
		return nil, errors.New("organization search must not exceed 320 characters")
	}
	if status != "" && status != "active" && status != "suspended" && status != "failed" && status != "provisioning" {
		return nil, errors.New("invalid organization status filter")
	}
	limit = boundedLimit(limit)
	rows, err := service.db.QueryContext(ctx, `
		SELECT organizations.id, organizations.slug, organizations.display_name, organizations.time_zone,
		       organizations.status, COALESCE(subscriptions.plan, 'starter'), COALESCE(subscriptions.status, 'active'),
		       COALESCE((
				SELECT MIN(users.email) FROM memberships
				JOIN users ON users.id = memberships.user_id
				WHERE memberships.organization_id = organizations.id AND memberships.role = 'owner'
		   ), ''),
		       (SELECT COUNT(*) FROM memberships WHERE organization_id = organizations.id),
		       COALESCE(usage_counters.lifetime_firearm_count, 0), COALESCE(usage_counters.document_bytes, 0),
		       COALESCE(usage_counters.reserved_document_bytes, 0), organizations.created_at, organizations.updated_at,
		       organizations.version
		FROM organizations
		`+entitlements.OwnerSubscriptionJoin("organizations.id")+`
		LEFT JOIN organization_usage usage_counters ON usage_counters.organization_id = organizations.id
		WHERE (
			? = '' OR organizations.id = ? OR organizations.slug = LOWER(?)
			OR LEFT(organizations.display_name, CHAR_LENGTH(?)) COLLATE utf8mb4_unicode_ci = ? COLLATE utf8mb4_unicode_ci
			OR EXISTS (
				SELECT 1 FROM memberships owner_memberships
				JOIN users owner_users ON owner_users.id = owner_memberships.user_id
				WHERE owner_memberships.organization_id = organizations.id
				  AND owner_memberships.role = 'owner' AND owner_users.email = LOWER(?)
			)
		)
		AND (? = '' OR organizations.status = ?)
		AND (? = '' OR organizations.created_at < ? OR (organizations.created_at = ? AND organizations.id < ?))
		ORDER BY organizations.created_at DESC, organizations.id DESC
		LIMIT ?
	`, query, query, query, query, query, query, status, status, beforeCreatedAt, beforeCreatedAt, beforeCreatedAt, beforeID, limit)
	if err != nil {
		return nil, fmt.Errorf("list administration organizations: %w", err)
	}
	defer rows.Close()
	var organizations []OrganizationSummary
	for rows.Next() {
		var organization OrganizationSummary
		if err := rows.Scan(&organization.ID, &organization.Slug, &organization.DisplayName, &organization.TimeZone,
			&organization.Status, &organization.Plan, &organization.PlanStatus, &organization.OwnerEmail,
			&organization.MemberCount, &organization.LifetimeFirearmCount, &organization.DocumentBytes,
			&organization.ReservedDocumentBytes, &organization.CreatedAt, &organization.UpdatedAt,
			&organization.Version); err != nil {
			return nil, fmt.Errorf("scan administration organization: %w", err)
		}
		organizations = append(organizations, organization)
	}
	return organizations, rows.Err()
}

func (service *Service) Organization(ctx context.Context, actor Actor, organizationID string) (OrganizationDetail, error) {
	if err := service.authorize(ctx, actor, CapabilityOrganizationsRead); err != nil {
		return OrganizationDetail{}, err
	}
	if err := validateID(organizationID); err != nil {
		return OrganizationDetail{}, ErrNotFound
	}
	var detail OrganizationDetail
	err := service.db.QueryRowContext(ctx, `
		SELECT organizations.id, organizations.slug, organizations.display_name, organizations.time_zone,
		       organizations.status, COALESCE(subscriptions.plan, 'starter'), COALESCE(subscriptions.status, 'active'),
		       COALESCE((SELECT MIN(users.email) FROM memberships JOIN users ON users.id = memberships.user_id
		                 WHERE memberships.organization_id = organizations.id AND memberships.role = 'owner'), ''),
		       (SELECT COUNT(*) FROM memberships WHERE organization_id = organizations.id),
		       COALESCE(usage_counters.lifetime_firearm_count, 0), COALESCE(usage_counters.document_bytes, 0),
		       COALESCE(usage_counters.reserved_document_bytes, 0), organizations.created_at, organizations.updated_at,
		       organizations.version, organizations.suspended_at, organizations.suspension_reason
		FROM organizations
		`+entitlements.OwnerSubscriptionJoin("organizations.id")+`
		LEFT JOIN organization_usage usage_counters ON usage_counters.organization_id = organizations.id
		WHERE organizations.id = ?
	`, organizationID).Scan(&detail.ID, &detail.Slug, &detail.DisplayName, &detail.TimeZone, &detail.Status,
		&detail.Plan, &detail.PlanStatus, &detail.OwnerEmail, &detail.MemberCount, &detail.LifetimeFirearmCount,
		&detail.DocumentBytes, &detail.ReservedDocumentBytes, &detail.CreatedAt, &detail.UpdatedAt,
		&detail.Version, &detail.SuspendedAt, &detail.SuspensionReason)
	if errors.Is(err, sql.ErrNoRows) {
		return OrganizationDetail{}, ErrNotFound
	}
	if err != nil {
		return OrganizationDetail{}, fmt.Errorf("load administration organization: %w", err)
	}
	rows, err := service.db.QueryContext(ctx, `
		SELECT users.id, users.email, users.display_name, users.status, memberships.role, memberships.created_at
		FROM memberships JOIN users ON users.id = memberships.user_id
		WHERE memberships.organization_id = ?
		ORDER BY FIELD(memberships.role, 'owner', 'admin', 'collaborator', 'guest', 'inspector'),
		         users.display_name COLLATE utf8mb4_unicode_ci, users.id
	`, organizationID)
	if err != nil {
		return OrganizationDetail{}, fmt.Errorf("list administration organization members: %w", err)
	}
	for rows.Next() {
		var member OrganizationMember
		if err := rows.Scan(&member.UserID, &member.Email, &member.DisplayName, &member.UserStatus, &member.Role, &member.CreatedAt); err != nil {
			rows.Close()
			return OrganizationDetail{}, fmt.Errorf("scan administration organization member: %w", err)
		}
		detail.Members = append(detail.Members, member)
	}
	if err := rows.Close(); err != nil {
		return OrganizationDetail{}, err
	}
	detail.RecentEvents, err = service.auditEvents(ctx, "", organizationID, 20)
	return detail, err
}

func (service *Service) AuditEvents(ctx context.Context, actor Actor, query string, limit int) ([]AuditEvent, error) {
	if err := service.authorize(ctx, actor, CapabilityAuditRead); err != nil {
		return nil, err
	}
	query = strings.TrimSpace(query)
	if len(query) > 255 {
		return nil, errors.New("audit search must not exceed 255 characters")
	}
	if query == "" {
		return service.auditEvents(ctx, "", "", boundedLimit(limit))
	}
	rows, err := service.db.QueryContext(ctx, `
		SELECT events.id, events.actor_user_id, users.display_name, events.action, events.subject_type,
		       events.subject_id, events.organization_id, events.reason, events.request_id, events.occurred_at
		FROM platform_audit_events events
		LEFT JOIN users ON users.id = events.actor_user_id
		WHERE events.action = ? OR events.subject_id = ? OR events.organization_id = ? OR events.request_id = ?
		ORDER BY events.occurred_at DESC, events.id DESC
		LIMIT ?
	`, query, query, query, query, boundedLimit(limit))
	if err != nil {
		return nil, fmt.Errorf("search platform audit events: %w", err)
	}
	defer rows.Close()
	var events []AuditEvent
	for rows.Next() {
		var event AuditEvent
		if err := rows.Scan(&event.ID, &event.ActorUserID, &event.ActorName, &event.Action, &event.SubjectType,
			&event.SubjectID, &event.OrganizationID, &event.Reason, &event.RequestID, &event.OccurredAt); err != nil {
			return nil, fmt.Errorf("scan platform audit search result: %w", err)
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

func (service *Service) auditEvents(ctx context.Context, subjectType, subjectID string, limit int) ([]AuditEvent, error) {
	rows, err := service.db.QueryContext(ctx, `
		SELECT events.id, events.actor_user_id, users.display_name, events.action, events.subject_type,
		       events.subject_id, events.organization_id, events.reason, events.request_id, events.occurred_at
		FROM platform_audit_events events
		LEFT JOIN users ON users.id = events.actor_user_id
		WHERE (? = '' OR (events.subject_type = ? AND events.subject_id = ?)
		                OR (? = '' AND events.organization_id = ?))
		ORDER BY events.occurred_at DESC, events.id DESC
		LIMIT ?
	`, subjectID, subjectType, subjectID, subjectType, subjectID, limit)
	if err != nil {
		return nil, fmt.Errorf("list platform audit events: %w", err)
	}
	defer rows.Close()
	var events []AuditEvent
	for rows.Next() {
		var event AuditEvent
		if err := rows.Scan(&event.ID, &event.ActorUserID, &event.ActorName, &event.Action, &event.SubjectType,
			&event.SubjectID, &event.OrganizationID, &event.Reason, &event.RequestID, &event.OccurredAt); err != nil {
			return nil, fmt.Errorf("scan platform audit event: %w", err)
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

func boundedLimit(limit int) int {
	if limit < 1 {
		return 50
	}
	if limit > 100 {
		return 100
	}
	return limit
}
