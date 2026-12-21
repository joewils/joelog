package administration

import (
	"context"
	"database/sql"
	"errors"
)

type Role string
type Capability string

const RoleSuperuser Role = "superuser"

const (
	CapabilityDashboardRead               Capability = "platform.dashboard.read"
	CapabilityUsersRead                   Capability = "platform.users.read"
	CapabilityUsersSuspend                Capability = "platform.users.suspend"
	CapabilityUsersSessionsRevoke         Capability = "platform.users.sessions.revoke"
	CapabilityUsersRecoverySend           Capability = "platform.users.recovery.send"
	CapabilityUsersPlanManage             Capability = "platform.users.plan.manage"
	CapabilityOrganizationsRead           Capability = "platform.organizations.read"
	CapabilityOrganizationsSuspend        Capability = "platform.organizations.suspend"
	CapabilityOrganizationsProvisionRetry Capability = "platform.organizations.provision.retry"
	CapabilityOrganizationsUsageReconcile Capability = "platform.organizations.usage.reconcile"
	CapabilityAuditRead                   Capability = "platform.audit.read"
)

var (
	ErrForbidden          = errors.New("platform administration access is forbidden")
	ErrInvalidSession     = errors.New("platform administration session is invalid")
	ErrRecentAuthRequired = errors.New("recent platform authentication is required")
	ErrConflict           = errors.New("platform administration record changed")
	ErrNotFound           = errors.New("platform administration record not found")
)

type Actor struct {
	UserID string
	Role   Role
}

func (actor Actor) Can(capability Capability) bool {
	if actor.Role != RoleSuperuser {
		return false
	}
	switch capability {
	case CapabilityDashboardRead,
		CapabilityUsersRead,
		CapabilityUsersSuspend,
		CapabilityUsersSessionsRevoke,
		CapabilityUsersRecoverySend,
		CapabilityUsersPlanManage,
		CapabilityOrganizationsRead,
		CapabilityOrganizationsSuspend,
		CapabilityOrganizationsProvisionRetry,
		CapabilityOrganizationsUsageReconcile,
		CapabilityAuditRead:
		return true
	default:
		return false
	}
}

func (service *Service) authorize(ctx context.Context, actor Actor, capability Capability) error {
	if !actor.Can(capability) {
		return ErrForbidden
	}
	var allowed int
	if err := service.db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM platform_admin_grants grants
			JOIN users ON users.id = grants.user_id
			WHERE grants.user_id = ? AND grants.role = ? AND grants.revoked_at IS NULL
			  AND users.status = 'active'
		)
	`, actor.UserID, actor.Role).Scan(&allowed); err != nil || allowed != 1 {
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return ErrForbidden
		}
		return ErrForbidden
	}
	return nil
}
