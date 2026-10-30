package web

import (
	"errors"
	"net/http"

	"github.com/joewils/joeffl/internal/entitlements"
	"github.com/joewils/joeffl/internal/organizations"
)

type teamPageData struct {
	Team           organizations.Team
	CSRFToken      string
	Error          string
	Notice         string
	InviteURL      string
	CanCollaborate bool
}

type invitationPageData struct {
	CSRFToken string
	Token     string
	Error     string
}

func (handlers *authHandlers) registerCollaboration(mux *http.ServeMux) {
	mux.Handle("GET /organizations/{organizationID}/members", handlers.requireUser(handlers.requireVerified(http.HandlerFunc(handlers.showTeam))))
	mux.Handle("POST /organizations/{organizationID}/invitations", handlers.requireUser(handlers.requireVerified(http.HandlerFunc(handlers.inviteMember))))
	mux.Handle("POST /organizations/{organizationID}/invitations/{invitationID}/revoke", handlers.requireUser(handlers.requireVerified(http.HandlerFunc(handlers.revokeInvitation))))
	mux.Handle("POST /organizations/{organizationID}/members/{memberUserID}/remove", handlers.requireUser(handlers.requireVerified(http.HandlerFunc(handlers.removeMember))))
	mux.Handle("GET /invitations/{token}", handlers.requireUser(handlers.requireVerified(http.HandlerFunc(handlers.showInvitation))))
	mux.Handle("POST /invitations/{token}/accept", handlers.requireUser(handlers.requireVerified(http.HandlerFunc(handlers.acceptInvitation))))
}

func (handlers *authHandlers) showTeam(response http.ResponseWriter, request *http.Request) {
	handlers.renderTeam(response, request, http.StatusOK, "", "", "")
}

func (handlers *authHandlers) inviteMember(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 16<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	user := currentUser(request.Context())
	invitation, err := handlers.collaboration.Invite(request.Context(), organizations.InviteInput{
		ActorUserID:    user.ID,
		OrganizationID: request.PathValue("organizationID"),
		Email:          request.PostFormValue("email"),
		Role:           organizations.Role(request.PostFormValue("role")),
	})
	if err != nil {
		handlers.renderTeam(response, request, collaborationErrorStatus(err), err.Error(), "", "")
		return
	}
	if handlers.mailer != nil {
		body := "You have been invited to a JoeLog firearm collection.\n\nOpen this link to accept the invitation:\n\n" + handlers.publicBaseURL + "/invitations/" + invitation.Token
		if err := handlers.mailer.Send(request.Context(), invitation.Email, "You have been invited to a JoeLog collection", body); err != nil {
			handlers.logger.Error("deliver invitation", "request_id", RequestID(request.Context()), "error", err)
			handlers.renderTeam(response, request, http.StatusInternalServerError, "The invitation was created but the email could not be delivered.", "", "")
			return
		}
	} else if !handlers.exposeDevTokens {
		handlers.renderTeam(response, request, http.StatusInternalServerError, "Email delivery is unavailable.", "", "")
		return
	}
	developmentURL := ""
	if handlers.exposeDevTokens {
		developmentURL = "/invitations/" + invitation.Token
	}
	handlers.renderTeam(response, request, http.StatusCreated, "", "Invitation sent to "+invitation.Email+".", developmentURL)
}

func (handlers *authHandlers) revokeInvitation(response http.ResponseWriter, request *http.Request) {
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	user := currentUser(request.Context())
	organizationID := request.PathValue("organizationID")
	err := handlers.collaboration.RevokeInvitation(request.Context(), user.ID, organizationID, request.PathValue("invitationID"))
	if err != nil {
		handlers.renderTeam(response, request, collaborationErrorStatus(err), err.Error(), "", "")
		return
	}
	http.Redirect(response, request, "/organizations/"+organizationID+"/members", http.StatusSeeOther)
}

func (handlers *authHandlers) removeMember(response http.ResponseWriter, request *http.Request) {
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	user := currentUser(request.Context())
	organizationID := request.PathValue("organizationID")
	err := handlers.collaboration.RemoveMember(request.Context(), user.ID, organizationID, request.PathValue("memberUserID"))
	if err != nil {
		handlers.renderTeam(response, request, collaborationErrorStatus(err), err.Error(), "", "")
		return
	}
	http.Redirect(response, request, "/organizations/"+organizationID+"/members", http.StatusSeeOther)
}

func (handlers *authHandlers) showInvitation(response http.ResponseWriter, request *http.Request) {
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	handlers.render(response, http.StatusOK, "invitation", invitationPageData{
		CSRFToken: token,
		Token:     request.PathValue("token"),
	})
}

func (handlers *authHandlers) acceptInvitation(response http.ResponseWriter, request *http.Request) {
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	user := currentUser(request.Context())
	membership, err := handlers.collaboration.Accept(request.Context(), request.PathValue("token"), user.ID)
	if err != nil {
		token, tokenErr := handlers.csrf.token(response, request)
		if tokenErr != nil {
			http.Error(response, "create form token", http.StatusInternalServerError)
			return
		}
		handlers.render(response, http.StatusUnprocessableEntity, "invitation", invitationPageData{
			CSRFToken: token,
			Token:     request.PathValue("token"),
			Error:     organizations.ErrInvalidInvitation.Error(),
		})
		return
	}
	handlers.setOrganizationCookie(response, membership.OrganizationID)
	http.Redirect(response, request, "/app", http.StatusSeeOther)
}

func (handlers *authHandlers) renderTeam(response http.ResponseWriter, request *http.Request, status int, message, notice, inviteURL string) {
	user := currentUser(request.Context())
	team, err := handlers.collaboration.Team(request.Context(), user.ID, request.PathValue("organizationID"))
	if err != nil {
		if errors.Is(err, organizations.ErrForbidden) {
			http.Error(response, "forbidden", http.StatusForbidden)
			return
		}
		handlers.logger.Error("load organization team", "request_id", RequestID(request.Context()), "error", err)
		http.Error(response, "load team", http.StatusInternalServerError)
		return
	}
	organization, err := handlers.organizations.ForUser(request.Context(), user.ID, request.PathValue("organizationID"))
	if err != nil {
		http.Error(response, "forbidden", http.StatusForbidden)
		return
	}
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	team.OrganizationName = organization.Label()
	handlers.render(response, status, "team", teamPageData{
		Team:           team,
		CSRFToken:      token,
		Error:          message,
		Notice:         notice,
		InviteURL:      inviteURL,
		CanCollaborate: entitlements.ForPlan(organization.Plan).CanCollaborate,
	})
}

func collaborationErrorStatus(err error) int {
	if errors.Is(err, organizations.ErrForbidden) || errors.Is(err, organizations.ErrPlanUnavailable) {
		return http.StatusForbidden
	}
	return http.StatusUnprocessableEntity
}
