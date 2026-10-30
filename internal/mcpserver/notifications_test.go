package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type notificationMailer struct {
	mu       sync.Mutex
	fail     bool
	messages []string
}

func (mailer *notificationMailer) Send(_ context.Context, _, _, body string) error {
	mailer.mu.Lock()
	defer mailer.mu.Unlock()
	if mailer.fail {
		return errors.New("SMTP unavailable")
	}
	mailer.messages = append(mailer.messages, body)
	return nil
}

func TestInvitationEncryptedOutboxRetriesAndReceiptPlanReplay(t *testing.T) {
	fixture := newMutationFixture(t)
	mailer := &notificationMailer{fail: true}
	fixture.server.dependencies.Mailer = mailer
	fixture.server.dependencies.Form4473Key = bytes.Repeat([]byte{7}, 32)
	fixture.server.dependencies.PublicBaseURL = "https://app.example.test"
	var logs bytes.Buffer
	fixture.server.dependencies.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
	if _, err := fixture.manager.DB().Exec(`UPDATE organization_subscriptions SET plan = 'collector_plus' WHERE organization_id = ?`, fixture.orgID); err != nil {
		t.Fatal(err)
	}
	input := inviteMutationInput{Email: "recipient@example.test", Role: organizations.RoleCollaborator}
	token := fixture.confirmation(t, "collaboration_invite", input)
	var invitation organizations.Invitation
	run := func(ctx context.Context, _ *inventory.Service) (any, error) {
		var err error
		invitation, err = organizations.NewCollaborationService(fixture.manager.DB()).Invite(ctx, organizations.InviteInput{
			ActorUserID: fixture.actor, OrganizationID: fixture.orgID, Email: input.Email, Role: input.Role,
		})
		if err != nil {
			return nil, err
		}
		if err := fixture.server.enqueueInvitation(ctx, invitation); err != nil {
			return nil, err
		}
		return map[string]any{"invitation_id": invitation.ID, "delivery": "queued"}, nil
	}
	result := fixture.server.mutate(fixture.ctx, fixture.orgID, "team:manage", "collaboration_invite", input, "invite-key", token, true, run)
	if !result.OK {
		t.Fatalf("invite failed: %+v", result.Error)
	}
	var ciphertext, receipt []byte
	var attempts int
	if err := fixture.manager.DB().QueryRow(`SELECT encrypted_payload, attempts FROM mcp_notification_outbox`).Scan(&ciphertext, &attempts); err != nil {
		t.Fatal(err)
	}
	if err := fixture.manager.DB().QueryRow(`SELECT result_json FROM mcp_mutation_receipts WHERE operation = 'collaboration_invite'`).Scan(&receipt); err != nil {
		t.Fatal(err)
	}
	if len(ciphertext) == 0 || bytes.Contains(ciphertext, []byte(invitation.Token)) || bytes.Contains(receipt, []byte(invitation.Token)) || attempts != 1 {
		t.Fatal("notification capability leaked or failed delivery was not retained")
	}
	if !strings.Contains(logs.String(), "delivery failed") || strings.Contains(logs.String(), invitation.Token) ||
		strings.Contains(logs.String(), input.Email) || strings.Contains(logs.String(), "SMTP unavailable") {
		t.Fatal("notification warning missing or contains sensitive error content")
	}
	assertStatus := func(want string, attempts int) {
		t.Helper()
		statusInput := notificationStatusInput{OrganizationID: fixture.orgID, InvitationID: invitation.ID}
		arguments, _ := json.Marshal(statusInput)
		_, status, err := fixture.server.notificationStatus(fixture.ctx, &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Arguments: arguments}}, statusInput)
		if err != nil || !status.OK {
			t.Fatalf("notification status failed: result=%+v err=%v", status.Error, err)
		}
		value := status.Data.(notificationStatusDTO)
		if value.Status != want || value.Attempts != attempts {
			t.Fatalf("notification status=%+v, want %s attempts=%d", value, want, attempts)
		}
	}
	assertStatus("retry_pending", 1)
	retry := fixture.server.mutate(fixture.ctx, fixture.orgID, "team:manage", "collaboration_invite", input, "invite-key", token, true, run)
	if !retry.OK || fixture.count(t, `SELECT COUNT(*) FROM invitations`) != 1 || fixture.count(t, `SELECT COUNT(*) FROM mcp_notification_outbox`) != 1 {
		t.Fatal("identical retry duplicated invitation or notification")
	}
	mailer.fail = false
	if _, err := fixture.manager.DB().Exec(`UPDATE mcp_notification_outbox SET available_at = 0`); err != nil {
		t.Fatal(err)
	}
	if processed, err := fixture.server.deliverNotification(fixture.ctx); err != nil || !processed {
		t.Fatalf("deliver retry: processed=%v error=%v", processed, err)
	}
	if len(mailer.messages) != 1 || !strings.Contains(mailer.messages[0], "https://app.example.test/invitations/"+invitation.Token) {
		t.Fatal("notification did not deliver the website invitation link")
	}
	assertStatus("delivered", 2)
	if fixture.count(t, `SELECT COUNT(*) FROM mcp_notification_outbox WHERE state = 'delivered' AND encrypted_payload IS NULL`) != 1 {
		t.Fatal("delivered capability was not erased")
	}
	if processed, err := fixture.server.deliverNotification(fixture.ctx); processed || err != nil {
		t.Fatal("delivered notification was sent again")
	}
	if _, err := fixture.manager.DB().Exec(`UPDATE memberships SET role = 'collaborator' WHERE organization_id = ? AND user_id = ?`, fixture.orgID, fixture.actor); err != nil {
		t.Fatal(err)
	}
	statusInput := notificationStatusInput{OrganizationID: fixture.orgID, InvitationID: invitation.ID}
	statusArgs, _ := json.Marshal(statusInput)
	_, deniedStatus, err := fixture.server.notificationStatus(fixture.ctx, &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Arguments: statusArgs}}, statusInput)
	if err != nil || deniedStatus.OK || deniedStatus.Error.Code != "forbidden" {
		t.Fatal("notification status exposed delivery metadata to collaborator")
	}
	if _, err := fixture.manager.DB().Exec(`UPDATE memberships SET role = 'owner' WHERE organization_id = ? AND user_id = ?`, fixture.orgID, fixture.actor); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.manager.DB().Exec(`UPDATE organization_subscriptions SET plan = 'starter' WHERE organization_id = ?`, fixture.orgID); err != nil {
		t.Fatal(err)
	}
	downgraded := fixture.server.mutate(fixture.ctx, fixture.orgID, "team:manage", "collaboration_invite", input, "invite-key", token, true, run)
	if downgraded.OK || downgraded.Error.Code != "plan_unavailable" {
		t.Fatalf("downgraded receipt replay bypassed entitlement: %+v", downgraded.Error)
	}
}

func TestNotificationRollbackAndRevocationCancelDelivery(t *testing.T) {
	fixture := newMutationFixture(t)
	mailer := &notificationMailer{}
	fixture.server.dependencies.Mailer = mailer
	fixture.server.dependencies.Form4473Key = bytes.Repeat([]byte{9}, 32)
	fixture.server.dependencies.PublicBaseURL = "https://app.example.test"
	if _, err := fixture.manager.DB().Exec(`UPDATE organization_subscriptions SET plan = 'collector_plus' WHERE organization_id = ?`, fixture.orgID); err != nil {
		t.Fatal(err)
	}
	input := inviteMutationInput{Email: "recipient@example.test", Role: organizations.RoleCollaborator}
	token := fixture.confirmation(t, "collaboration_invite", input)
	result := fixture.server.mutate(fixture.ctx, fixture.orgID, "team:manage", "collaboration_invite", input, "rollback-invite", token, true,
		func(ctx context.Context, _ *inventory.Service) (any, error) {
			invitation, err := organizations.NewCollaborationService(fixture.manager.DB()).Invite(ctx, organizations.InviteInput{
				ActorUserID: fixture.actor, OrganizationID: fixture.orgID, Email: input.Email, Role: input.Role,
			})
			if err != nil {
				return nil, err
			}
			if err := fixture.server.enqueueInvitation(ctx, invitation); err != nil {
				return nil, err
			}
			return nil, errors.New("fail after notification queued")
		})
	if result.OK || fixture.count(t, `SELECT COUNT(*) FROM invitations`) != 0 ||
		fixture.count(t, `SELECT COUNT(*) FROM mcp_notification_outbox`) != 0 || len(mailer.messages) != 0 {
		t.Fatal("rollback leaked notification or invitation")
	}
	invitation, err := organizations.NewCollaborationService(fixture.manager.DB()).Invite(fixture.ctx, organizations.InviteInput{
		ActorUserID: fixture.actor, OrganizationID: fixture.orgID, Email: input.Email, Role: input.Role,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.server.enqueueInvitation(fixture.ctx, invitation); err != nil {
		t.Fatal(err)
	}
	if err := organizations.NewCollaborationService(fixture.manager.DB()).RevokeInvitation(fixture.ctx, fixture.actor, fixture.orgID, invitation.ID); err != nil {
		t.Fatal(err)
	}
	if processed, err := fixture.server.deliverNotification(fixture.ctx); err != nil || !processed {
		t.Fatalf("cancel revoked notification: processed=%v err=%v", processed, err)
	}
	if len(mailer.messages) != 0 || fixture.count(t, `SELECT COUNT(*) FROM mcp_notification_outbox WHERE state = 'cancelled' AND encrypted_payload IS NULL`) != 1 {
		t.Fatal("revoked invitation email was delivered")
	}
}

func TestConnectionRevocationJoinsReceiptTransaction(t *testing.T) {
	fixture := newMutationFixture(t)
	otherGrant, err := fixture.server.dependencies.OAuth.CreateGrant(fixture.ctx, fixture.actor, []string{"identity:read"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	input := connectionRevokeInput{GrantID: otherGrant.ID}
	// Account confirmations use the actor UUID namespace, not a collection.
	fixture.orgID = fixture.actor
	token := fixture.confirmation(t, "connection_revoke", input)
	run := func(ctx context.Context) (any, error) {
		err := fixture.server.dependencies.OAuth.RevokeGrant(ctx, fixture.actor, input.GrantID)
		return map[string]any{"grant_id": input.GrantID, "revoked": true}, err
	}
	failedResult := fixture.server.mutateAccount(fixture.ctx, "connections:revoke", "connection_revoke", input, "revoke", token, true,
		func(ctx context.Context) (any, error) {
			if _, err := run(ctx); err != nil {
				return nil, err
			}
			return nil, errors.New("fail after revocation")
		})
	if failedResult.OK || fixture.count(t, `SELECT COUNT(*) FROM mcp_oauth_grants WHERE id = ? AND revoked_at IS NOT NULL`, otherGrant.ID) != 0 {
		t.Fatal("connection revocation committed outside receipt transaction")
	}
	result := fixture.server.mutateAccount(fixture.ctx, "connections:revoke", "connection_revoke", input, "revoke", token, true, run)
	if !result.OK {
		t.Fatalf("revocation failed: %+v", result.Error)
	}
}
