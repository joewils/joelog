package development

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/joewils/joeffl/internal/identity"
	"github.com/joewils/joeffl/internal/organizations"
	"github.com/joewils/joeffl/internal/platform/database"
)

type collaborationResult struct {
	adminEmail     string
	guestEmail     string
	inspectorEmail string
	pendingEmail   string
	inspectorID    string
}

const pendingInviteEmail = "pending@joecode.com"

var collaboratorSeeds = []struct {
	email string
	name  string
	role  organizations.Role
}{
	{"dana@joecode.com", "Dana Admin", organizations.RoleAdmin},
	{"gary@joecode.com", "Gary Guest", organizations.RoleGuest},
	{"ivan@joecode.com", "Ivan Inspector", organizations.RoleInspector},
}

func ensureCollaborators(ctx context.Context, manager *database.MariaDBManager, auth *identity.AuthService, organizationID, actorID string) (collaborationResult, error) {
	collaboration := organizations.NewCollaborationService(manager.Control())
	result := collaborationResult{
		adminEmail: "dana@joecode.com", guestEmail: "gary@joecode.com",
		inspectorEmail: "ivan@joecode.com", pendingEmail: pendingInviteEmail,
	}
	for _, seed := range collaboratorSeeds {
		user, err := ensureUser(ctx, manager.Control(), auth, seed.email, seed.name)
		if err != nil {
			return result, err
		}
		if seed.role == organizations.RoleInspector {
			result.inspectorID = user.ID
		}
		member, err := membershipExists(ctx, manager.Control(), organizationID, user.ID)
		if err != nil {
			return result, err
		}
		if member {
			continue
		}
		invitation, err := collaboration.Invite(ctx, organizations.InviteInput{
			ActorUserID: actorID, OrganizationID: organizationID, Email: seed.email, Role: seed.role,
		})
		if err != nil {
			return result, fmt.Errorf("invite development %s: %w", seed.email, err)
		}
		if _, err := collaboration.Accept(ctx, invitation.Token, user.ID); err != nil {
			return result, fmt.Errorf("accept development %s: %w", seed.email, err)
		}
	}

	pending, err := pendingInvitationExists(ctx, manager.Control(), organizationID, pendingInviteEmail)
	if err != nil {
		return result, err
	}
	if !pending {
		if _, err := collaboration.Invite(ctx, organizations.InviteInput{
			ActorUserID: actorID, OrganizationID: organizationID, Email: pendingInviteEmail, Role: organizations.RoleCollaborator,
		}); err != nil && !errors.Is(err, organizations.ErrInvitationExists) {
			return result, fmt.Errorf("create development pending invitation: %w", err)
		}
	}
	return result, nil
}

func membershipExists(ctx context.Context, db *sql.DB, organizationID, userID string) (bool, error) {
	var exists int
	if err := db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM memberships WHERE organization_id = ? AND user_id = ?)
	`, organizationID, userID).Scan(&exists); err != nil {
		return false, fmt.Errorf("check development membership: %w", err)
	}
	return exists == 1, nil
}

func pendingInvitationExists(ctx context.Context, db *sql.DB, organizationID, email string) (bool, error) {
	var exists int
	if err := db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM invitations
			WHERE organization_id = ? AND pending_email = ?
		)
	`, organizationID, email).Scan(&exists); err != nil {
		return false, fmt.Errorf("check development pending invitation: %w", err)
	}
	return exists == 1, nil
}
