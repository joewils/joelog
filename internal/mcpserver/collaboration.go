package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type teamInput struct {
	OrganizationID string `json:"organization_id"`
	Page           int    `json:"page,omitempty"`
	PageSize       int    `json:"page_size,omitempty"`
}

type inviteMutationInput struct {
	Email string             `json:"email"`
	Role  organizations.Role `json:"role"`
}

type invitationMutationInput struct {
	InvitationID string `json:"invitation_id"`
}

type memberMutationInput struct {
	UserID string `json:"user_id"`
}

type accountMutationInput[T any] struct {
	Input          T      `json:"input"`
	IdempotencyKey string `json:"idempotency_key"`
	Confirmation   string `json:"confirmation,omitempty"`
}

type organizationCreateInput struct {
	Slug        string `json:"slug"`
	DisplayName string `json:"display_name"`
	TimeZone    string `json:"time_zone,omitempty"`
}

type invitationAcceptInput struct {
	OrganizationID  string `json:"organization_id"`
	InvitationToken string `json:"invitation_token"`
}

type connectionRevokeInput struct {
	GrantID string `json:"grant_id"`
}

func strictMutationArguments[T any](req *mcp.CallToolRequest, input *T) error {
	if req == nil || req.Params == nil {
		return errors.New("invalid mutation arguments")
	}
	decoder := json.NewDecoder(bytes.NewReader(req.Params.Arguments))
	decoder.DisallowUnknownFields()
	return decoder.Decode(input)
}

func addAccountMutation[T any](s *Server, server *mcp.Server, name, description, scope string, consequential bool, run func(context.Context, string, T) (any, error)) {
	mcp.AddTool(server, &mcp.Tool{
		Name: name, Description: description,
		Annotations: &mcp.ToolAnnotations{DestructiveHint: boolPointer(consequential), IdempotentHint: true, OpenWorldHint: boolPointer(false)},
	}, wrapEnvelope(func(ctx context.Context, req *mcp.CallToolRequest, input accountMutationInput[T]) (*mcp.CallToolResult, toolEnvelope, error) {
		if err := strictMutationArguments(req, &input); err != nil {
			return nil, toolEnvelope{}, err
		}
		info, err := s.tokenInfo(ctx)
		if err != nil {
			return nil, failedFor(err), nil
		}
		return nil, s.mutateAccount(ctx, scope, name, input.Input, input.IdempotencyKey, input.Confirmation, consequential, func(ctx context.Context) (any, error) {
			return run(ctx, info.UserID, input.Input)
		}), nil
	}))
}

func addTeamMutation[T any](s *Server, server *mcp.Server, name, description string, run func(context.Context, *organizations.CollaborationService, string, string, T) (any, error)) {
	mcp.AddTool(server, &mcp.Tool{
		Name: name, Description: description,
		Annotations: &mcp.ToolAnnotations{DestructiveHint: boolPointer(true), IdempotentHint: true, OpenWorldHint: boolPointer(false)},
	}, wrapEnvelope(func(ctx context.Context, req *mcp.CallToolRequest, input mutationInput[T]) (*mcp.CallToolResult, toolEnvelope, error) {
		if err := strictMutationArguments(req, &input); err != nil {
			return nil, toolEnvelope{}, err
		}
		info, err := s.tokenInfo(ctx)
		if err != nil {
			return nil, failedFor(err), nil
		}
		return nil, s.mutate(ctx, input.OrganizationID, "team:manage", name, input.Input, input.IdempotencyKey, input.Confirmation, true,
			func(ctx context.Context, _ *inventory.Service) (any, error) {
				store, err := s.dependencies.Tenants.OpenTenant(ctx, input.OrganizationID)
				if err != nil {
					return nil, err
				}
				defer store.Close()
				return run(ctx, organizations.NewCollaborationService(store.DB()), info.UserID, input.OrganizationID, input.Input)
			}), nil
	}))
}

func (s *Server) registerCollaborationTools(server *mcp.Server) {
	addTeamMutation(s, server, "collaboration_invite", "Create a role- and plan-checked invitation and queue encrypted, durable email delivery. Requires confirmation. Invitation capability tokens are never returned.",
		func(ctx context.Context, service *organizations.CollaborationService, actor, orgID string, input inviteMutationInput) (any, error) {
			invitation, err := service.Invite(ctx, organizations.InviteInput{ActorUserID: actor, OrganizationID: orgID, Email: input.Email, Role: input.Role})
			if err != nil {
				return nil, err
			}
			if err := s.enqueueInvitation(ctx, invitation); err != nil {
				return nil, err
			}
			return map[string]any{
				"invitation_id": invitation.ID, "organization_id": invitation.OrganizationID,
				"email": invitation.Email, "role": invitation.Role,
				"expires_at": invitation.ExpiresAt, "delivery": "queued",
			}, nil
		})
	addTeamMutation(s, server, "collaboration_revoke", "Revoke a pending invitation with current membership-management permissions and exact-input confirmation.",
		func(ctx context.Context, service *organizations.CollaborationService, actor, orgID string, input invitationMutationInput) (any, error) {
			err := service.RevokeInvitation(ctx, actor, orgID, input.InvitationID)
			return map[string]any{"invitation_id": input.InvitationID, "revoked": true}, err
		})
	addTeamMutation(s, server, "collaboration_remove", "Remove an eligible member and revoke their website sessions atomically. Owners cannot be removed. Requires confirmation.",
		func(ctx context.Context, service *organizations.CollaborationService, actor, orgID string, input memberMutationInput) (any, error) {
			err := service.RemoveMember(ctx, actor, orgID, input.UserID)
			return map[string]any{"user_id": input.UserID, "removed": true}, err
		})
	addAccountMutation(s, server, "organization_create", "Create and provision a collection atomically. Does not add the new collection to this delegated grant: renewed consent is required.", "organizations:create", false,
		func(ctx context.Context, actor string, input organizationCreateInput) (any, error) {
			org, err := s.dependencies.Organizations.Create(ctx, organizations.CreateInput{
				OwnerUserID: actor, Slug: input.Slug, DisplayName: input.DisplayName, TimeZone: input.TimeZone,
			})
			if err != nil {
				return nil, err
			}
			return map[string]any{"organization": toOrganizationDTO(org), "next_action": "renew_consent"}, nil
		})
	addAccountMutation(s, server, "collaboration_accept", "Accept an invitation addressed to your account email. Account confirmation uses your user ID as organization_id. Membership creation never expands this grant's collection consent.", "invitations:accept", true,
		func(ctx context.Context, actor string, input invitationAcceptInput) (any, error) {
			member, err := organizations.NewCollaborationService(s.dependencies.DB).AcceptForOrganization(ctx, input.InvitationToken, actor, input.OrganizationID)
			if err != nil {
				return nil, err
			}
			return map[string]any{"organization_id": member.OrganizationID, "role": member.Role, "next_action": "renew_consent"}, nil
		})
	addAccountMutation(s, server, "connection_revoke", "Revoke one of your delegated connections. Account confirmation uses your user ID as organization_id. Revoking your current connection ends access immediately.", "connections:revoke", true,
		func(ctx context.Context, actor string, input connectionRevokeInput) (any, error) {
			err := s.dependencies.OAuth.RevokeGrant(ctx, actor, input.GrantID)
			return map[string]any{"grant_id": input.GrantID, "revoked": true}, err
		})
}

// Kept separate so collection composition can expose the bounded team view even
// when mutation tools are disabled.
func (s *Server) registerTeamReadTools(server *mcp.Server) {
	mcp.AddTool(server, &mcp.Tool{
		Name: "team_list", Description: "Page through a collection's members and pending invitations using current owner/admin visibility. Never returns invitation capability tokens.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPointer(false)},
	}, wrapEnvelope(s.teamList))
	mcp.AddTool(server, &mcp.Tool{
		Name: "notification_status", Description: "Get the current delivery state, retry count, and next retry time for one invitation notification. Owner/admin only; never returns recipient addresses, email bodies, or invitation capabilities.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPointer(false)},
	}, wrapEnvelope(s.notificationStatus))
}

func (s *Server) teamList(ctx context.Context, req *mcp.CallToolRequest, input teamInput) (*mcp.CallToolResult, toolEnvelope, error) {
	if err := rejectUnknown(req, "organization_id", "page", "page_size"); err != nil {
		return nil, toolEnvelope{}, err
	}
	if input.Page == 0 {
		input.Page = 1
	}
	if input.PageSize == 0 {
		input.PageSize = 25
	}
	page := platformdb.Page{Number: input.Page, Size: input.PageSize}
	if err := page.Validate(); err != nil {
		return nil, mutationError(err), nil
	}
	info, org, err := s.resolveOrganization(ctx, input.OrganizationID, "team:read")
	if err != nil {
		return nil, failedFor(err), nil
	}
	store, err := s.dependencies.Tenants.OpenTenant(ctx, org.ID)
	if err != nil {
		return nil, failed("temporarily_unavailable", "The collection is temporarily unavailable.", true), nil
	}
	defer store.Close()
	team, err := organizations.NewCollaborationService(store.DB()).Team(ctx, info.UserID, org.ID, page)
	if err != nil {
		return nil, mutationError(err), nil
	}
	return nil, toolEnvelope{OK: true, Data: map[string]any{
		"organization_id": org.ID, "members": team.Members, "invitations": team.Invitations,
		"page": page.Number, "page_size": page.Size,
	}}, nil
}
