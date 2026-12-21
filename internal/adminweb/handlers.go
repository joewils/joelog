package adminweb

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/joewils/joeffl/internal/administration"
	"github.com/joewils/joeffl/internal/entitlements"
)

func (handlers *handlers) showLogin(response http.ResponseWriter, request *http.Request) {
	token, ok := handlers.token(response, request)
	if !ok {
		return
	}
	handlers.render(response, http.StatusOK, "admin-login", pageData{
		Title: "Operator sign in", CSRFToken: token, ReturnTo: safeReturnTo(request.URL.Query().Get("return_to")),
	})
}

func (handlers *handlers) login(response http.ResponseWriter, request *http.Request) {
	if !handlers.validateForm(response, request) {
		return
	}
	if !handlers.limiter.allow("login:"+remoteAddress(request), 10, 15*time.Minute) {
		http.Error(response, "too many requests", http.StatusTooManyRequests)
		return
	}
	host, err := requestHostname(request)
	if err != nil {
		http.Error(response, "invalid request host", http.StatusBadRequest)
		return
	}
	session, err := handlers.service.StartSession(request.Context(), request.PostFormValue("email"), request.PostFormValue("password"), request.PostFormValue("mfa_code"), host)
	if err != nil {
		token, ok := handlers.token(response, request)
		if !ok {
			return
		}
		handlers.logger.Warn("administration authentication failed", "request_id", currentRequestID(request.Context()))
		if auditErr := handlers.service.RecordAuthenticationFailure(request.Context(), currentRequestID(request.Context())); auditErr != nil {
			handlers.logger.Error("audit administration authentication failure", "request_id", currentRequestID(request.Context()), "error", auditErr)
		}
		handlers.render(response, http.StatusUnprocessableEntity, "admin-login", pageData{
			Title: "Operator sign in", CSRFToken: token, Error: "Invalid credentials or operator access.",
			ReturnTo: safeReturnTo(request.PostFormValue("return_to")),
		})
		return
	}
	http.SetCookie(response, &http.Cookie{
		Name: handlers.sessionCookieName(), Value: session.Token, Path: "/", Expires: session.ExpiresAt,
		MaxAge: int(session.ExpiresAt.Sub(handlers.serviceTime()).Seconds()), HttpOnly: true,
		Secure: handlers.secureCookies, SameSite: http.SameSiteStrictMode,
	})
	http.Redirect(response, request, safeReturnTo(request.PostFormValue("return_to")), http.StatusSeeOther)
}

func (handlers *handlers) showReauthenticate(response http.ResponseWriter, request *http.Request) {
	token, ok := handlers.token(response, request)
	if !ok {
		return
	}
	handlers.render(response, http.StatusOK, "admin-reauth", pageData{
		Title: "Confirm operator access", CSRFToken: token, Principal: currentPrincipal(request.Context()),
		ReturnTo: safeReturnTo(request.URL.Query().Get("return_to")),
	})
}

func (handlers *handlers) reauthenticate(response http.ResponseWriter, request *http.Request) {
	if !handlers.validateForm(response, request) {
		return
	}
	cookie, _ := request.Cookie(handlers.sessionCookieName())
	host, err := requestHostname(request)
	if err == nil {
		err = handlers.service.Reauthenticate(request.Context(), cookie.Value, host, request.PostFormValue("password"), request.PostFormValue("mfa_code"))
	}
	if err != nil {
		token, ok := handlers.token(response, request)
		if !ok {
			return
		}
		handlers.render(response, http.StatusUnprocessableEntity, "admin-reauth", pageData{
			Title: "Confirm operator access", CSRFToken: token, Principal: currentPrincipal(request.Context()),
			Error: "Authentication failed.", ReturnTo: safeReturnTo(request.PostFormValue("return_to")),
		})
		return
	}
	http.Redirect(response, request, safeReturnTo(request.PostFormValue("return_to")), http.StatusSeeOther)
}

func (handlers *handlers) logout(response http.ResponseWriter, request *http.Request) {
	if !handlers.validateForm(response, request) {
		return
	}
	if cookie, err := request.Cookie(handlers.sessionCookieName()); err == nil {
		_ = handlers.service.RevokeSession(request.Context(), cookie.Value)
	}
	handlers.clearSessionCookie(response)
	http.Redirect(response, request, "/admin/login", http.StatusSeeOther)
}

func (handlers *handlers) dashboard(response http.ResponseWriter, request *http.Request) {
	principal := currentPrincipal(request.Context())
	dashboard, err := handlers.service.Dashboard(request.Context(), principal.Actor)
	if err != nil {
		http.Error(response, "load administration dashboard", http.StatusInternalServerError)
		return
	}
	token, ok := handlers.token(response, request)
	if !ok {
		return
	}
	handlers.render(response, http.StatusOK, "admin-dashboard", pageData{
		Title: "Operations", CSRFToken: token, Principal: principal, Dashboard: dashboard,
		Notice: request.URL.Query().Get("notice"),
	})
}

func (handlers *handlers) users(response http.ResponseWriter, request *http.Request) {
	principal := currentPrincipal(request.Context())
	query := strings.TrimSpace(request.URL.Query().Get("q"))
	status := strings.TrimSpace(request.URL.Query().Get("status"))
	users, err := handlers.service.ListUsers(request.Context(), principal.Actor, query, status,
		request.URL.Query().Get("before"), request.URL.Query().Get("before_id"), 50)
	if err != nil {
		http.Error(response, "load users", http.StatusInternalServerError)
		return
	}
	if !strings.Contains(query, "@") {
		for index := range users {
			users[index].Email = maskEmail(users[index].Email)
		}
	}
	token, ok := handlers.token(response, request)
	if !ok {
		return
	}
	data := pageData{Title: "Users", CSRFToken: token, Principal: principal, Users: users, Query: query, FilterStatus: status}
	if len(users) == 50 {
		data.NextBefore = users[len(users)-1].CreatedAt
		data.NextBeforeID = users[len(users)-1].ID
	}
	handlers.render(response, http.StatusOK, "admin-users", data)
}

func (handlers *handlers) user(response http.ResponseWriter, request *http.Request) {
	handlers.renderUser(response, request, http.StatusOK, "")
}

func (handlers *handlers) renderUser(response http.ResponseWriter, request *http.Request, status int, message string) {
	principal := currentPrincipal(request.Context())
	detail, err := handlers.service.User(request.Context(), principal.Actor, request.PathValue("userID"))
	if errors.Is(err, administration.ErrNotFound) {
		http.NotFound(response, request)
		return
	}
	if err != nil {
		http.Error(response, "load user", http.StatusInternalServerError)
		return
	}
	token, ok := handlers.token(response, request)
	if !ok {
		return
	}
	handlers.render(response, status, "admin-user", pageData{
		Title: detail.DisplayName, CSRFToken: token, Principal: principal, User: &detail, Error: message,
		Notice: request.URL.Query().Get("notice"), Plans: entitlements.Plans, PlanStatuses: entitlements.SubscriptionStatuses,
	})
}

func (handlers *handlers) suspendUser(response http.ResponseWriter, request *http.Request) {
	handlers.changeUserStatus(response, request, true)
}

func (handlers *handlers) reactivateUser(response http.ResponseWriter, request *http.Request) {
	handlers.changeUserStatus(response, request, false)
}

func (handlers *handlers) changeUserStatus(response http.ResponseWriter, request *http.Request, suspend bool) {
	if !handlers.validateConfirmedAction(response, request) {
		return
	}
	input, err := userLifecycleInput(request)
	if err == nil {
		if suspend {
			err = handlers.service.SuspendUser(request.Context(), currentPrincipal(request.Context()).Actor, input)
		} else {
			err = handlers.service.ReactivateUser(request.Context(), currentPrincipal(request.Context()).Actor, input)
		}
	}
	if err != nil {
		handlers.renderUser(response, request, http.StatusUnprocessableEntity, publicActionError(err))
		return
	}
	http.Redirect(response, request, "/admin/users/"+request.PathValue("userID")+"?notice=updated", http.StatusSeeOther)
}

func (handlers *handlers) revokeUserSessions(response http.ResponseWriter, request *http.Request) {
	if !handlers.validateConfirmedAction(response, request) {
		return
	}
	err := handlers.service.RevokeUserSessions(request.Context(), currentPrincipal(request.Context()).Actor,
		request.PathValue("userID"), request.PostFormValue("reason"), currentRequestID(request.Context()))
	if err != nil {
		handlers.renderUser(response, request, http.StatusUnprocessableEntity, publicActionError(err))
		return
	}
	http.Redirect(response, request, "/admin/users/"+request.PathValue("userID")+"?notice=sessions-revoked", http.StatusSeeOther)
}

func (handlers *handlers) requestRecovery(response http.ResponseWriter, request *http.Request) {
	if !handlers.validateConfirmedAction(response, request) {
		return
	}
	if handlers.mailer == nil {
		handlers.renderUser(response, request, http.StatusServiceUnavailable, "Email delivery is unavailable.")
		return
	}
	recovery, err := handlers.service.RequestRecovery(request.Context(), currentPrincipal(request.Context()).Actor,
		request.PathValue("userID"), request.PostFormValue("kind"), request.PostFormValue("reason"), currentRequestID(request.Context()))
	if err == nil {
		var subject, target, body string
		if recovery.Kind == "email_verification" {
			subject = "Verify your JoeLog email"
			target = handlers.publicBaseURL + "/verify-email/confirm/" + url.PathEscape(recovery.Token.Token)
			body = "Verify your JoeLog email address:\n\n" + target + "\n"
		} else {
			subject = "Reset your JoeLog password"
			target = handlers.publicBaseURL + "/reset-password/" + url.PathEscape(recovery.Token.Token)
			body = "Reset your JoeLog password:\n\n" + target + "\n"
		}
		err = handlers.mailer.Send(request.Context(), recovery.Email, subject, body)
	}
	if err != nil {
		handlers.renderUser(response, request, http.StatusUnprocessableEntity, publicActionError(err))
		return
	}
	http.Redirect(response, request, "/admin/users/"+request.PathValue("userID")+"?notice=recovery-sent", http.StatusSeeOther)
}

func (handlers *handlers) setUserPlan(response http.ResponseWriter, request *http.Request) {
	if !handlers.validateConfirmedAction(response, request) {
		return
	}
	version, err := strconv.ParseInt(request.PostFormValue("plan_version"), 10, 64)
	if err != nil {
		handlers.renderUser(response, request, http.StatusUnprocessableEntity, "Invalid plan version.")
		return
	}
	_, err = handlers.service.SetUserPlan(request.Context(), currentPrincipal(request.Context()).Actor, administration.SetUserPlanInput{
		UserID: request.PathValue("userID"), Plan: entitlements.Plan(request.PostFormValue("plan")),
		Status: request.PostFormValue("plan_status"), CurrentPeriodEnd: request.PostFormValue("period_end"),
		ExpectedVersion: version, Reason: request.PostFormValue("reason"), RequestID: currentRequestID(request.Context()),
	})
	if err != nil {
		handlers.renderUser(response, request, http.StatusUnprocessableEntity, publicActionError(err))
		return
	}
	http.Redirect(response, request, "/admin/users/"+request.PathValue("userID")+"?notice=plan-updated", http.StatusSeeOther)
}

func (handlers *handlers) organizations(response http.ResponseWriter, request *http.Request) {
	principal := currentPrincipal(request.Context())
	query := strings.TrimSpace(request.URL.Query().Get("q"))
	status := strings.TrimSpace(request.URL.Query().Get("status"))
	organizations, err := handlers.service.ListOrganizations(request.Context(), principal.Actor, query, status,
		request.URL.Query().Get("before"), request.URL.Query().Get("before_id"), 50)
	if err != nil {
		http.Error(response, "load organizations", http.StatusInternalServerError)
		return
	}
	if !strings.Contains(query, "@") {
		for index := range organizations {
			organizations[index].OwnerEmail = maskEmail(organizations[index].OwnerEmail)
		}
	}
	token, ok := handlers.token(response, request)
	if !ok {
		return
	}
	data := pageData{Title: "Organizations", CSRFToken: token, Principal: principal, Organizations: organizations, Query: query, FilterStatus: status}
	if len(organizations) == 50 {
		data.NextBefore = organizations[len(organizations)-1].CreatedAt
		data.NextBeforeID = organizations[len(organizations)-1].ID
	}
	handlers.render(response, http.StatusOK, "admin-organizations", data)
}

func (handlers *handlers) organization(response http.ResponseWriter, request *http.Request) {
	handlers.renderOrganization(response, request, http.StatusOK, "")
}

func (handlers *handlers) renderOrganization(response http.ResponseWriter, request *http.Request, status int, message string) {
	principal := currentPrincipal(request.Context())
	detail, err := handlers.service.Organization(request.Context(), principal.Actor, request.PathValue("organizationID"))
	if errors.Is(err, administration.ErrNotFound) {
		http.NotFound(response, request)
		return
	}
	if err != nil {
		http.Error(response, "load organization", http.StatusInternalServerError)
		return
	}
	token, ok := handlers.token(response, request)
	if !ok {
		return
	}
	handlers.render(response, status, "admin-organization", pageData{
		Title: detail.DisplayName, CSRFToken: token, Principal: principal, Organization: &detail, Error: message,
		Notice: request.URL.Query().Get("notice"),
	})
}

func (handlers *handlers) suspendOrganization(response http.ResponseWriter, request *http.Request) {
	handlers.changeOrganizationStatus(response, request, true)
}

func (handlers *handlers) reactivateOrganization(response http.ResponseWriter, request *http.Request) {
	handlers.changeOrganizationStatus(response, request, false)
}

func (handlers *handlers) changeOrganizationStatus(response http.ResponseWriter, request *http.Request, suspend bool) {
	if !handlers.validateConfirmedAction(response, request) {
		return
	}
	input, err := organizationMaintenanceInput(request)
	if err == nil {
		statusInput := administration.SuspendOrganizationInput{
			OrganizationID: input.OrganizationID, ExpectedVersion: input.ExpectedVersion,
			Reason: input.Reason, RevokeSessions: request.PostFormValue("revoke_sessions") == "yes", RequestID: input.RequestID,
		}
		if suspend {
			err = handlers.service.SuspendOrganization(request.Context(), currentPrincipal(request.Context()).Actor, statusInput)
		} else {
			err = handlers.service.ReactivateOrganization(request.Context(), currentPrincipal(request.Context()).Actor, statusInput)
		}
	}
	if err != nil {
		handlers.renderOrganization(response, request, http.StatusUnprocessableEntity, publicActionError(err))
		return
	}
	http.Redirect(response, request, "/admin/organizations/"+request.PathValue("organizationID")+"?notice=updated", http.StatusSeeOther)
}

func (handlers *handlers) retryProvisioning(response http.ResponseWriter, request *http.Request) {
	if !handlers.validateConfirmedAction(response, request) {
		return
	}
	input, err := organizationMaintenanceInput(request)
	if err == nil {
		err = handlers.service.RetryProvisioning(request.Context(), currentPrincipal(request.Context()).Actor, input)
	}
	if err != nil {
		handlers.renderOrganization(response, request, http.StatusUnprocessableEntity, publicActionError(err))
		return
	}
	http.Redirect(response, request, "/admin/organizations/"+request.PathValue("organizationID")+"?notice=provisioned", http.StatusSeeOther)
}

func (handlers *handlers) reconcileUsage(response http.ResponseWriter, request *http.Request) {
	if !handlers.validateConfirmedAction(response, request) {
		return
	}
	input, err := organizationMaintenanceInput(request)
	if err == nil {
		var job administration.ReconciliationJob
		job, err = handlers.service.QueueUsageReconciliation(request.Context(), currentPrincipal(request.Context()).Actor, input)
		if err == nil {
			err = handlers.service.ProcessUsageReconciliation(request.Context(), currentPrincipal(request.Context()).Actor, job, input.Reason, input.RequestID)
		}
	}
	if err != nil {
		handlers.renderOrganization(response, request, http.StatusUnprocessableEntity, publicActionError(err))
		return
	}
	http.Redirect(response, request, "/admin/organizations/"+request.PathValue("organizationID")+"?notice=usage-reconciled", http.StatusSeeOther)
}

func (handlers *handlers) audit(response http.ResponseWriter, request *http.Request) {
	principal := currentPrincipal(request.Context())
	query := strings.TrimSpace(request.URL.Query().Get("q"))
	events, err := handlers.service.AuditEvents(request.Context(), principal.Actor, query, 100)
	if err != nil {
		http.Error(response, "load platform audit", http.StatusInternalServerError)
		return
	}
	token, ok := handlers.token(response, request)
	if !ok {
		return
	}
	handlers.render(response, http.StatusOK, "admin-audit", pageData{
		Title: "Platform audit", CSRFToken: token, Principal: principal, Events: events, Query: query,
	})
}

func (handlers *handlers) validateConfirmedAction(response http.ResponseWriter, request *http.Request) bool {
	if !handlers.validateForm(response, request) {
		return false
	}
	if request.PostFormValue("confirm") != "yes" {
		http.Error(response, "confirmation is required", http.StatusUnprocessableEntity)
		return false
	}
	return true
}

func userLifecycleInput(request *http.Request) (administration.SuspendUserInput, error) {
	version, err := strconv.ParseInt(request.PostFormValue("version"), 10, 64)
	if err != nil {
		return administration.SuspendUserInput{}, errors.New("invalid user version")
	}
	return administration.SuspendUserInput{
		UserID: request.PathValue("userID"), ExpectedVersion: version,
		Reason: request.PostFormValue("reason"), RequestID: currentRequestID(request.Context()),
	}, nil
}

func organizationMaintenanceInput(request *http.Request) (administration.MaintenanceInput, error) {
	version, err := strconv.ParseInt(request.PostFormValue("version"), 10, 64)
	if err != nil {
		return administration.MaintenanceInput{}, errors.New("invalid organization version")
	}
	return administration.MaintenanceInput{
		OrganizationID: request.PathValue("organizationID"), ExpectedVersion: version,
		Reason: request.PostFormValue("reason"), RequestID: currentRequestID(request.Context()),
	}, nil
}

func publicActionError(err error) string {
	switch {
	case errors.Is(err, administration.ErrConflict):
		return "This record changed. Reload the page and review its current state."
	case errors.Is(err, administration.ErrForbidden):
		return "This action is not permitted."
	case errors.Is(err, administration.ErrNotFound):
		return "The requested record was not found."
	default:
		return "The action could not be completed. Review the current state and try again."
	}
}

func (handlers *handlers) serviceTime() time.Time {
	return time.Now()
}
