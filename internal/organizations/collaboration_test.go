package organizations

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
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

func createOwnerOrganization(t *testing.T, manager *platformdb.Manager, email, slug string) (identity.User, Organization) {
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
	return owner, organization
}

func createUser(t *testing.T, manager *platformdb.Manager, email string) identity.User {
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
