package organizations

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/joewils/joeffl/internal/identity"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

func TestInvitationAcceptanceIsEmailBoundAndSingleUse(t *testing.T) {
	manager := openTestManager(t)
	owner, organization := createOwnerOrganization(t, manager, "owner@example.com", "owner-ffl")
	invitedUser := createUser(t, manager, "member@example.com")
	wrongUser := createUser(t, manager, "wrong@example.com")
	service := NewCollaborationService(manager.Control())

	invitation, err := service.Invite(context.Background(), InviteInput{
		ActorUserID:    owner.ID,
		OrganizationID: organization.ID,
		Email:          "Member@Example.com",
		Role:           RoleCollaborator,
	})
	if err != nil {
		t.Fatalf("create invitation: %v", err)
	}
	if len(invitation.Token) != 43 {
		t.Fatalf("expected a 256-bit invitation token, got length %d", len(invitation.Token))
	}
	var storedDigest []byte
	if err := manager.Control().QueryRow(`SELECT token_digest FROM invitations WHERE id = ?`, invitation.ID).Scan(&storedDigest); err != nil {
		t.Fatalf("load invitation digest: %v", err)
	}
	expectedDigest := sha256.Sum256(mustDecodeInvitationToken(t, invitation.Token))
	if string(storedDigest) != string(expectedDigest[:]) {
		t.Fatal("expected only the invitation token digest to be stored")
	}

	if _, err := service.Accept(context.Background(), invitation.Token, wrongUser.ID); !errors.Is(err, ErrInvalidInvitation) {
		t.Fatalf("expected wrong email to reject invitation, got %v", err)
	}
	membership, err := service.Accept(context.Background(), invitation.Token, invitedUser.ID)
	if err != nil {
		t.Fatalf("accept invitation: %v", err)
	}
	if membership.OrganizationID != organization.ID || membership.UserID != invitedUser.ID || membership.Role != RoleCollaborator {
		t.Fatalf("unexpected accepted membership: %#v", membership)
	}
	if _, err := service.Accept(context.Background(), invitation.Token, invitedUser.ID); !errors.Is(err, ErrInvalidInvitation) {
		t.Fatalf("expected invitation reuse to fail, got %v", err)
	}
}

func TestStarterPlanCannotInvite(t *testing.T) {
	manager := openTestManager(t)
	owner, organization := createOwnerOrganization(t, manager, "starter@example.com", "starter-ffl")
	if _, err := manager.Control().Exec(`UPDATE organization_subscriptions SET plan = 'starter' WHERE organization_id = ?`, organization.ID); err != nil {
		t.Fatalf("set Starter plan: %v", err)
	}
	service := NewCollaborationService(manager.Control())
	_, err := service.Invite(context.Background(), InviteInput{
		ActorUserID: owner.ID, OrganizationID: organization.ID, Email: "member@example.com", Role: RoleGuest,
	})
	if !errors.Is(err, ErrPlanUnavailable) {
		t.Fatalf("Starter invitation error=%v, want plan denial", err)
	}
}

func TestCollaborationSuspendsAndRestoresWithPlan(t *testing.T) {
	manager := openTestManager(t)
	owner, organization := createOwnerOrganization(t, manager, "restore-owner@example.com", "restore-ffl")
	member := createUser(t, manager, "restore-member@example.com")
	collaboration := NewCollaborationService(manager.Control())
	invitation, err := collaboration.Invite(context.Background(), InviteInput{
		ActorUserID: owner.ID, OrganizationID: organization.ID, Email: member.Email, Role: RoleCollaborator,
	})
	if err != nil {
		t.Fatalf("invite collaborator: %v", err)
	}
	if _, err := collaboration.Accept(context.Background(), invitation.Token, member.ID); err != nil {
		t.Fatalf("accept collaboration: %v", err)
	}
	service := NewService(manager.Control(), manager)
	if _, err := manager.Control().Exec(`UPDATE organization_subscriptions SET plan = 'starter' WHERE organization_id = ?`, organization.ID); err != nil {
		t.Fatalf("downgrade organization: %v", err)
	}
	if _, err := service.ForUser(context.Background(), member.ID, organization.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("member access after downgrade error=%v, want forbidden", err)
	}
	if _, err := manager.Control().Exec(`UPDATE organization_subscriptions SET plan = 'collector_plus' WHERE organization_id = ?`, organization.ID); err != nil {
		t.Fatalf("restore organization plan: %v", err)
	}
	resolved, err := service.ForUser(context.Background(), member.ID, organization.ID)
	if err != nil || resolved.Role != string(RoleCollaborator) {
		t.Fatalf("restored collaboration=%#v error=%v", resolved, err)
	}
}

func TestConcurrentInvitationAcceptanceIsSingleUse(t *testing.T) {
	manager := openTestManager(t)
	owner, organization := createOwnerOrganization(t, manager, "owner@example.com", "owner-ffl")
	member := createUser(t, manager, "member@example.com")
	service := NewCollaborationService(manager.Control())
	invitation, err := service.Invite(context.Background(), InviteInput{
		ActorUserID:    owner.ID,
		OrganizationID: organization.ID,
		Email:          member.Email,
		Role:           RoleCollaborator,
	})
	if err != nil {
		t.Fatalf("create invitation: %v", err)
	}

	start := make(chan struct{})
	results := make(chan error, 2)
	var workers sync.WaitGroup
	for range 2 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			_, err := service.Accept(context.Background(), invitation.Token, member.ID)
			results <- err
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
		case errors.Is(err, ErrInvalidInvitation):
			rejected++
		default:
			t.Fatalf("unexpected invitation acceptance result: %v", err)
		}
	}
	if succeeded != 1 || rejected != 1 {
		t.Fatalf("expected one success and one rejection, got success=%d rejected=%d", succeeded, rejected)
	}
}

func TestInvitationAcceptanceRejectsAmbiguousDigestAcrossOrganizations(t *testing.T) {
	manager := openTestManager(t)
	firstOwner, firstOrganization := createOwnerOrganization(t, manager, "first@example.com", "first-ffl")
	secondOwner, secondOrganization := createOwnerOrganization(t, manager, "second@example.com", "second-ffl")
	member := createUser(t, manager, "member@example.com")
	service := NewCollaborationService(manager.Control())
	firstInvitation, err := service.Invite(context.Background(), InviteInput{
		ActorUserID:    firstOwner.ID,
		OrganizationID: firstOrganization.ID,
		Email:          member.Email,
		Role:           RoleGuest,
	})
	if err != nil {
		t.Fatalf("create first invitation: %v", err)
	}
	secondInvitation, err := service.Invite(context.Background(), InviteInput{
		ActorUserID:    secondOwner.ID,
		OrganizationID: secondOrganization.ID,
		Email:          member.Email,
		Role:           RoleGuest,
	})
	if err != nil {
		t.Fatalf("create second invitation: %v", err)
	}
	digest := sha256.Sum256(mustDecodeInvitationToken(t, firstInvitation.Token))
	if _, err := manager.Control().Exec(`
		UPDATE invitations SET token_digest = ? WHERE organization_id = ? AND id = ?
	`, digest[:], secondOrganization.ID, secondInvitation.ID); err != nil {
		t.Fatalf("create cross-organization digest collision: %v", err)
	}

	if _, err := service.Accept(context.Background(), firstInvitation.Token, member.ID); !errors.Is(err, ErrInvalidInvitation) {
		t.Fatalf("expected ambiguous invitation token to fail closed, got %v", err)
	}
	var memberships int
	if err := manager.Control().QueryRow(`
		SELECT COUNT(*) FROM memberships WHERE user_id = ? AND organization_id IN (?, ?)
	`, member.ID, firstOrganization.ID, secondOrganization.ID).Scan(&memberships); err != nil {
		t.Fatalf("count ambiguous invitation memberships: %v", err)
	}
	if memberships != 0 {
		t.Fatalf("expected no membership from ambiguous token, got %d", memberships)
	}
}

func TestPendingInvitationRejectsDuplicateEmail(t *testing.T) {
	manager := openTestManager(t)
	owner, organization := createOwnerOrganization(t, manager, "owner@example.com", "owner-ffl")
	service := NewCollaborationService(manager.Control())
	if _, err := service.Invite(context.Background(), InviteInput{
		ActorUserID:    owner.ID,
		OrganizationID: organization.ID,
		Email:          "member@example.com",
		Role:           RoleGuest,
	}); err != nil {
		t.Fatalf("create invitation: %v", err)
	}
	if _, err := service.Invite(context.Background(), InviteInput{
		ActorUserID:    owner.ID,
		OrganizationID: organization.ID,
		Email:          "MEMBER@example.com",
		Role:           RoleCollaborator,
	}); !errors.Is(err, ErrInvitationExists) {
		t.Fatalf("expected duplicate pending invitation error, got %v", err)
	}
}

func TestInvitationAuthorizationCannotCrossOrganizationsOrEscalate(t *testing.T) {
	manager := openTestManager(t)
	firstOwner, firstOrganization := createOwnerOrganization(t, manager, "first@example.com", "first-ffl")
	_, secondOrganization := createOwnerOrganization(t, manager, "second@example.com", "second-ffl")
	member := createUser(t, manager, "member@example.com")
	service := NewCollaborationService(manager.Control())

	if _, err := service.Invite(context.Background(), InviteInput{
		ActorUserID:    firstOwner.ID,
		OrganizationID: secondOrganization.ID,
		Email:          member.Email,
		Role:           RoleCollaborator,
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected cross-organization invite to be forbidden, got %v", err)
	}

	invitation, err := service.Invite(context.Background(), InviteInput{
		ActorUserID:    firstOwner.ID,
		OrganizationID: firstOrganization.ID,
		Email:          member.Email,
		Role:           RoleCollaborator,
	})
	if err != nil {
		t.Fatalf("invite collaborator: %v", err)
	}
	if _, err := service.Accept(context.Background(), invitation.Token, member.ID); err != nil {
		t.Fatalf("accept collaborator invitation: %v", err)
	}
	if _, err := service.Invite(context.Background(), InviteInput{
		ActorUserID:    member.ID,
		OrganizationID: firstOrganization.ID,
		Email:          "another@example.com",
		Role:           RoleAdmin,
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected collaborator invite escalation to be forbidden, got %v", err)
	}
	if err := service.RemoveMember(context.Background(), member.ID, firstOrganization.ID, firstOwner.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected owner removal to be forbidden, got %v", err)
	}
}

func TestInvitationExpirationAndRevocation(t *testing.T) {
	manager := openTestManager(t)
	owner, organization := createOwnerOrganization(t, manager, "owner@example.com", "owner-ffl")
	member := createUser(t, manager, "member@example.com")
	currentTime := time.Now().UTC()
	service := newCollaborationService(manager.Control(), collaborationOptions{
		invitationTTL: time.Hour,
		random:        rand.Reader,
		now:           func() time.Time { return currentTime },
	})

	expiring, err := service.Invite(context.Background(), InviteInput{
		ActorUserID:    owner.ID,
		OrganizationID: organization.ID,
		Email:          member.Email,
		Role:           RoleGuest,
	})
	if err != nil {
		t.Fatalf("create expiring invitation: %v", err)
	}
	currentTime = currentTime.Add(2 * time.Hour)
	if _, err := service.Accept(context.Background(), expiring.Token, member.ID); !errors.Is(err, ErrInvalidInvitation) {
		t.Fatalf("expected expired invitation to fail, got %v", err)
	}
	if _, err := service.Invite(context.Background(), InviteInput{
		ActorUserID:    owner.ID,
		OrganizationID: organization.ID,
		Email:          member.Email,
		Role:           RoleCollaborator,
	}); err != nil {
		t.Fatalf("expected expired address to be re-invitable: %v", err)
	}

	otherMember := createUser(t, manager, "other@example.com")
	currentTime = time.Now().UTC()
	revoked, err := service.Invite(context.Background(), InviteInput{
		ActorUserID:    owner.ID,
		OrganizationID: organization.ID,
		Email:          otherMember.Email,
		Role:           RoleGuest,
	})
	if err != nil {
		t.Fatalf("create revocable invitation: %v", err)
	}
	if err := service.RevokeInvitation(context.Background(), owner.ID, organization.ID, revoked.ID); err != nil {
		t.Fatalf("revoke invitation: %v", err)
	}
	if _, err := service.Accept(context.Background(), revoked.Token, otherMember.ID); !errors.Is(err, ErrInvalidInvitation) {
		t.Fatalf("expected revoked invitation to fail, got %v", err)
	}
}

func TestRemoveMemberRevokesExistingSessions(t *testing.T) {
	manager := openTestManager(t)
	owner, organization := createOwnerOrganization(t, manager, "owner@example.com", "owner-ffl")
	member := createUser(t, manager, "member@example.com")
	service := NewCollaborationService(manager.Control())
	invitation, err := service.Invite(context.Background(), InviteInput{
		ActorUserID:    owner.ID,
		OrganizationID: organization.ID,
		Email:          member.Email,
		Role:           RoleGuest,
	})
	if err != nil {
		t.Fatalf("invite member: %v", err)
	}
	if _, err := service.Accept(context.Background(), invitation.Token, member.ID); err != nil {
		t.Fatalf("accept invitation: %v", err)
	}

	authService, err := identity.NewAuthService(manager.Control())
	if err != nil {
		t.Fatalf("create auth service: %v", err)
	}
	session, err := authService.StartSession(context.Background(), member.ID, "app.example.com")
	if err != nil {
		t.Fatalf("start member session: %v", err)
	}
	if err := service.RemoveMember(context.Background(), owner.ID, organization.ID, member.ID); err != nil {
		t.Fatalf("remove member: %v", err)
	}
	if _, err := authService.AuthenticateSession(context.Background(), session.Token, "app.example.com"); !errors.Is(err, identity.ErrInvalidSession) {
		t.Fatalf("expected removed member session to be revoked, got %v", err)
	}

	organizations := NewService(manager.Control(), manager)
	memberOrganizations, err := organizations.ListForUser(context.Background(), member.ID)
	if err != nil {
		t.Fatalf("list removed member organizations: %v", err)
	}
	if len(memberOrganizations) != 0 {
		t.Fatalf("expected removed membership to disappear, got %#v", memberOrganizations)
	}
}

func createOwnerOrganization(t *testing.T, manager *platformdb.MariaDBManager, email, slug string) (identity.User, Organization) {
	t.Helper()
	owner := createUser(t, manager, email)
	organization, err := NewService(manager.Control(), manager).Create(context.Background(), CreateInput{
		OwnerUserID: owner.ID,
		Slug:        slug,
		DisplayName: slug,
	})
	if err != nil {
		t.Fatalf("create owner organization: %v", err)
	}
	if _, err := manager.Control().Exec(`UPDATE organization_subscriptions SET plan = 'collector_plus' WHERE organization_id = ?`, organization.ID); err != nil {
		t.Fatalf("set collaboration test plan: %v", err)
	}
	return owner, organization
}

func createUser(t *testing.T, manager *platformdb.MariaDBManager, email string) identity.User {
	t.Helper()
	user, err := identity.NewRepository(manager.Control()).CreateUser(context.Background(), identity.CreateUserInput{
		Email:       email,
		DisplayName: email,
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	return user
}

func mustDecodeInvitationToken(t *testing.T, token string) []byte {
	t.Helper()
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		t.Fatalf("decode invitation token: %v", err)
	}
	return decoded
}
