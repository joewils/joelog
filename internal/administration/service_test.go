package administration

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/auditlog"
	"github.com/joewils/joeffl/internal/entitlements"
	"github.com/joewils/joeffl/internal/identity"
	"github.com/joewils/joeffl/internal/platform/database"
	"github.com/joewils/joeffl/internal/platform/database/dbtest"
)

func TestSuspendUserRevokesSessionsAndAppendsAudit(t *testing.T) {
	manager, service, actorID := administrationFixture(t)
	targetID := insertAdministrationUser(t, manager, "target@example.com")
	if _, err := manager.Control().Exec(`INSERT INTO mcp_oauth_grants
		(id, user_id, client_id, client_name, scopes, organization_ids, created_at, expires_at)
		VALUES (?, ?, 'test-client', 'Test Client', 'identity:read', '[]', UNIX_TIMESTAMP(), UNIX_TIMESTAMP() + 3600)`,
		uuid.NewString(), targetID); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Control().Exec(`
		INSERT INTO sessions (id, user_id, token_digest, audience_host, expires_at, created_at)
		VALUES (?, ?, ?, 'localhost', UNIX_TIMESTAMP() + 3600, UNIX_TIMESTAMP())
	`, uuid.NewString(), targetID, make([]byte, 32)); err != nil {
		t.Fatalf("insert target session: %v", err)
	}

	err := service.SuspendUser(context.Background(), Actor{UserID: actorID, Role: RoleSuperuser}, SuspendUserInput{
		UserID: targetID, ExpectedVersion: 1, Reason: "Reported account compromise", RequestID: "request-1",
	})
	if err != nil {
		t.Fatalf("suspend user: %v", err)
	}
	var status string
	var version int64
	var activeSessions int
	if err := manager.Control().QueryRow(`SELECT status, version FROM users WHERE id = ?`, targetID).Scan(&status, &version); err != nil {
		t.Fatalf("load suspended user: %v", err)
	}
	if err := manager.Control().QueryRow(`SELECT COUNT(*) FROM sessions WHERE user_id = ? AND revoked_at IS NULL`, targetID).Scan(&activeSessions); err != nil {
		t.Fatalf("count active sessions: %v", err)
	}
	if status != "suspended" || version != 2 || activeSessions != 0 {
		t.Fatalf("unexpected suspension state: status=%s version=%d active_sessions=%d", status, version, activeSessions)
	}
	var activeDelegations int
	if err := manager.Control().QueryRow(`SELECT COUNT(*) FROM mcp_oauth_grants WHERE user_id = ? AND revoked_at IS NULL`, targetID).Scan(&activeDelegations); err != nil || activeDelegations != 0 {
		t.Fatalf("suspension retained active delegated credentials: %d %v", activeDelegations, err)
	}
	if count, err := service.VerifyAudit(context.Background()); err != nil || count != 2 {
		t.Fatalf("verify platform audit: count=%d error=%v", count, err)
	}
	if err := service.SuspendUser(context.Background(), Actor{UserID: actorID, Role: RoleSuperuser}, SuspendUserInput{
		UserID: targetID, ExpectedVersion: 1, Reason: "stale request",
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected conflict for stale suspension, got %v", err)
	}
	if err := service.ReactivateUser(context.Background(), Actor{UserID: actorID, Role: RoleSuperuser}, SuspendUserInput{
		UserID: targetID, ExpectedVersion: 2, Reason: "Account recovered", RequestID: "request-reactivate",
	}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Control().QueryRow(`SELECT COUNT(*) FROM mcp_oauth_grants WHERE user_id = ? AND revoked_at IS NULL`, targetID).Scan(&activeDelegations); err != nil || activeDelegations != 0 {
		t.Fatalf("reactivation resurrected delegated credentials: %d %v", activeDelegations, err)
	}
}

func TestSuspendOrganizationWritesBothAuditChains(t *testing.T) {
	manager, service, actorID := administrationFixture(t)
	organizationID := uuid.NewString()
	if _, err := manager.Control().Exec(`
		INSERT INTO organizations (id, slug, display_name, time_zone, status)
		VALUES (?, 'admin-test', 'Admin Test', 'UTC', 'active')
	`, organizationID); err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	if err := manager.ProvisionTenant(context.Background(), organizationID); err != nil {
		t.Fatalf("provision organization: %v", err)
	}
	err := service.SuspendOrganization(context.Background(), Actor{UserID: actorID, Role: RoleSuperuser}, SuspendOrganizationInput{
		OrganizationID: organizationID, ExpectedVersion: 1, Reason: "Security incident", RequestID: "request-2",
	})
	if err != nil {
		t.Fatalf("suspend organization: %v", err)
	}
	if count, err := service.VerifyAudit(context.Background()); err != nil || count != 2 {
		t.Fatalf("verify platform audit: count=%d error=%v", count, err)
	}
	if count, err := auditlog.Verify(context.Background(), manager.Control(), organizationID); err != nil || count != 1 {
		t.Fatalf("verify tenant audit: count=%d error=%v", count, err)
	}
	if _, err := manager.ForOrganization(context.Background(), organizationID); err == nil {
		t.Fatal("expected suspended organization tenant access to fail")
	}
}

func TestLiveGrantIsRequiredAndLastGrantCannotBeRevoked(t *testing.T) {
	manager, service, actorID := administrationFixture(t)
	targetID := insertAdministrationUser(t, manager, "other@example.com")
	err := service.SuspendUser(context.Background(), Actor{UserID: targetID, Role: RoleSuperuser}, SuspendUserInput{
		UserID: actorID, ExpectedVersion: 1, Reason: "unauthorized",
	})
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected forbidden actor, got %v", err)
	}
	if err := service.RevokeSuperuser(context.Background(), actorID, "", "Cannot remove final operator", ""); err == nil {
		t.Fatal("expected last super-user revocation to fail")
	}
}

func TestAdminSessionIsIsolatedAndRequiresLiveGrant(t *testing.T) {
	manager := dbtest.OpenMariaDB(t)
	auth, err := identity.NewAuthService(manager.Control(), make([]byte, 32))
	if err != nil {
		t.Fatalf("create auth service: %v", err)
	}
	service, err := NewService(manager.Control(), auth, manager)
	if err != nil {
		t.Fatalf("create administration service: %v", err)
	}
	operatorID := insertAdministrationUser(t, manager, "session-operator@example.com")
	secondOperatorID := insertAdministrationUser(t, manager, "second-operator@example.com")
	if _, err := service.GrantSuperuser(context.Background(), operatorID, "", "Initial operator", ""); err != nil {
		t.Fatalf("grant operator: %v", err)
	}
	if _, err := service.GrantSuperuser(context.Background(), secondOperatorID, operatorID, "Second operator", ""); err != nil {
		t.Fatalf("grant second operator: %v", err)
	}
	if _, err := manager.Control().Exec(`
		INSERT INTO mfa_methods (id, user_id, kind, encrypted_secret, secret_nonce, confirmed_at)
		VALUES (?, ?, 'totp', ?, ?, UNIX_TIMESTAMP())
	`, uuid.NewString(), operatorID, []byte{1}, make([]byte, 12)); err != nil {
		t.Fatalf("insert confirmed MFA method: %v", err)
	}
	rawToken := make([]byte, 32)
	for index := range rawToken {
		rawToken[index] = byte(index + 1)
	}
	digest := sha256.Sum256(rawToken)
	now := time.Now().UTC()
	if _, err := manager.Control().Exec(`
		INSERT INTO platform_admin_sessions (
			id, user_id, token_digest, audience_host, issued_at, last_seen_at, recently_authenticated_at, expires_at
		) VALUES (?, ?, ?, 'admin.example.com', ?, ?, ?, ?)
	`, uuid.NewString(), operatorID, digest[:], now.Unix(), now.Unix(), now.Unix(), now.Add(time.Hour).Unix()); err != nil {
		t.Fatalf("insert admin session: %v", err)
	}
	token := "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"
	principal, err := service.AuthenticateSession(context.Background(), token, "admin.example.com")
	if err != nil || principal.Actor.UserID != operatorID {
		t.Fatalf("authenticate admin session: principal=%+v error=%v", principal, err)
	}
	if _, err := auth.AuthenticateSession(context.Background(), token, "admin.example.com"); !errors.Is(err, identity.ErrInvalidSession) {
		t.Fatalf("expected customer session isolation, got %v", err)
	}
	if err := service.RevokeSuperuser(context.Background(), operatorID, secondOperatorID, "Operator offboarded", ""); err != nil {
		t.Fatalf("revoke operator: %v", err)
	}
	if _, err := service.AuthenticateSession(context.Background(), token, "admin.example.com"); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("expected revoked grant to invalidate session, got %v", err)
	}
}

func TestRetryProvisioningAndReconcileUsage(t *testing.T) {
	manager, service, actorID := administrationFixture(t)
	actor := Actor{UserID: actorID, Role: RoleSuperuser}
	failedOrganizationID := uuid.NewString()
	if _, err := manager.Control().Exec(`
		INSERT INTO organizations (id, slug, display_name, time_zone, status)
		VALUES (?, 'failed-admin-test', 'Failed Admin Test', 'UTC', 'failed')
	`, failedOrganizationID); err != nil {
		t.Fatalf("insert failed organization: %v", err)
	}
	if err := service.RetryProvisioning(context.Background(), actor, MaintenanceInput{
		OrganizationID: failedOrganizationID, ExpectedVersion: 1, Reason: "Retry requested", RequestID: "request-3",
	}); err != nil {
		t.Fatalf("retry provisioning: %v", err)
	}
	var status string
	if err := manager.Control().QueryRow(`SELECT status FROM organizations WHERE id = ?`, failedOrganizationID).Scan(&status); err != nil || status != "active" {
		t.Fatalf("expected active provisioned organization, status=%q error=%v", status, err)
	}
	if _, err := manager.Control().Exec(`
		UPDATE organization_usage SET lifetime_firearm_count = 12 WHERE organization_id = ?
	`, failedOrganizationID); err != nil {
		t.Fatalf("introduce usage drift: %v", err)
	}
	input := MaintenanceInput{OrganizationID: failedOrganizationID, Reason: "Repair usage counters", RequestID: "request-4"}
	first, err := service.QueueUsageReconciliation(context.Background(), actor, input)
	if err != nil {
		t.Fatalf("queue usage reconciliation: %v", err)
	}
	second, err := service.QueueUsageReconciliation(context.Background(), actor, input)
	if err != nil || second.ID != first.ID {
		t.Fatalf("expected idempotent queue result: first=%+v second=%+v error=%v", first, second, err)
	}
	if err := service.ProcessUsageReconciliation(context.Background(), actor, first, input.Reason, input.RequestID); err != nil {
		t.Fatalf("process usage reconciliation: %v", err)
	}
	if err := entitlements.CheckUsage(context.Background(), manager.Control(), failedOrganizationID); err != nil {
		t.Fatalf("verify reconciled usage: %v", err)
	}
}

func administrationFixture(t *testing.T) (*database.MariaDBManager, *Service, string) {
	t.Helper()
	manager := dbtest.OpenMariaDB(t)
	auth, err := identity.NewAuthService(manager.Control(), make([]byte, 32))
	if err != nil {
		t.Fatalf("create auth service: %v", err)
	}
	service, err := NewService(manager.Control(), auth, manager)
	if err != nil {
		t.Fatalf("create administration service: %v", err)
	}
	actorID := insertAdministrationUser(t, manager, "operator@example.com")
	if _, err := service.GrantSuperuser(context.Background(), actorID, "", "Initial test operator", "fixture"); err != nil {
		t.Fatalf("grant test super user: %v", err)
	}
	return manager, service, actorID
}

func insertAdministrationUser(t *testing.T, manager *database.MariaDBManager, email string) string {
	t.Helper()
	userID := uuid.NewString()
	if _, err := manager.Control().Exec(`
		INSERT INTO users (id, email, display_name, email_verified_at)
		VALUES (?, ?, 'Administration Test', '2026-09-04T00:00:00.000000Z')
	`, userID, email); err != nil {
		t.Fatalf("insert administration user: %v", err)
	}
	return userID
}

func TestSetUserPlanAppliesToOwnedCollectionsWithVersionCheck(t *testing.T) {
	manager, service, actorID := administrationFixture(t)
	actor := Actor{UserID: actorID, Role: RoleSuperuser}
	ownerID := insertAdministrationUser(t, manager, "plan-owner@example.com")
	var organizationIDs []string
	for _, slug := range []string{"plan-one", "plan-two"} {
		organizationID := uuid.NewString()
		if _, err := manager.Control().Exec(`
			INSERT INTO organizations (id, slug, display_name, time_zone, status) VALUES (?, ?, ?, 'UTC', 'active')
		`, organizationID, slug, slug); err != nil {
			t.Fatal(err)
		}
		if _, err := manager.Control().Exec(`INSERT INTO memberships (organization_id, user_id, role) VALUES (?, ?, 'owner')`, organizationID, ownerID); err != nil {
			t.Fatal(err)
		}
		organizationIDs = append(organizationIDs, organizationID)
	}

	plan, err := service.SetUserPlan(context.Background(), actor, SetUserPlanInput{
		UserID: ownerID, Plan: entitlements.PlanCollector, ExpectedVersion: 0, Reason: "Annual Collector purchase", RequestID: "plan-1",
	})
	if err != nil || plan.Version != 1 || plan.OwnedCollections != 2 || plan.Status != "active" {
		t.Fatalf("assign plan=%+v error=%v", plan, err)
	}
	if _, err := service.SetUserPlan(context.Background(), actor, SetUserPlanInput{
		UserID: ownerID, Plan: entitlements.PlanCollectorPlus, ExpectedVersion: 0, Reason: "stale",
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale plan change error=%v, want conflict", err)
	}
	plan, err = service.SetUserPlan(context.Background(), actor, SetUserPlanInput{
		UserID: ownerID, Plan: entitlements.PlanCollectorPlus, Status: "canceled", CurrentPeriodEnd: "2099-01-31",
		ExpectedVersion: 1, Reason: "Upgrade then cancel at period end", RequestID: "plan-2",
	})
	if err != nil || plan.Version != 2 || plan.CurrentPeriodEnd != "2099-01-31T23:59:59.999999Z" {
		t.Fatalf("adjust plan=%+v error=%v", plan, err)
	}
	for _, organizationID := range organizationIDs {
		detail, err := service.Organization(context.Background(), actor, organizationID)
		if err != nil || detail.Plan != string(entitlements.PlanCollectorPlus) || detail.PlanStatus != "canceled" {
			t.Fatalf("organization plan=%q status=%q error=%v", detail.Plan, detail.PlanStatus, err)
		}
	}
	user, err := service.User(context.Background(), actor, ownerID)
	if err != nil || user.Plan != string(entitlements.PlanCollectorPlus) || user.PlanVersion != 2 {
		t.Fatalf("user plan=%q version=%d error=%v", user.Plan, user.PlanVersion, err)
	}
	if _, err := service.SetUserPlan(context.Background(), Actor{UserID: ownerID, Role: RoleSuperuser}, SetUserPlanInput{
		UserID: ownerID, Plan: entitlements.PlanStarter, ExpectedVersion: 2, Reason: "self service",
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("non-operator plan change error=%v, want forbidden", err)
	}
	if _, err := service.SetUserPlan(context.Background(), actor, SetUserPlanInput{
		UserID: ownerID, Plan: "enterprise", ExpectedVersion: 2, Reason: "invalid",
	}); err == nil {
		t.Fatal("expected invalid plan rejection")
	}
	if count, err := service.VerifyAudit(context.Background()); err != nil || count != 3 {
		t.Fatalf("verify platform audit: count=%d error=%v", count, err)
	}
}
