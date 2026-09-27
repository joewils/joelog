package web

import (
	"context"
	"errors"
	"net/http"

	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

type currentOrganizationContextKey struct{}
type currentTenantStoreContextKey struct{}

func (handlers *authHandlers) requireTenant(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if handlers.tenants == nil {
			http.Error(response, "tenant routing unavailable", http.StatusServiceUnavailable)
			return
		}
		user := currentUser(request.Context())
		organizationID := ""
		if cookie, err := request.Cookie(organizationCookieName); err == nil {
			organizationID = cookie.Value
		}
		var organization organizations.Organization
		var err error
		if organizationID != "" {
			organization, err = handlers.organizations.ForUser(request.Context(), user.ID, organizationID)
			if errors.Is(err, organizations.ErrForbidden) {
				retired, retiredErr := handlers.organizations.HasRetiredMembership(request.Context(), user.ID, organizationID)
				if retiredErr != nil || !retired || (request.Method != http.MethodGet && request.Method != http.MethodHead) {
					http.Error(response, "forbidden", http.StatusForbidden)
					return
				}
				// A retired selection (for example a replaced demo collection) falls back on safe reads only.
				organizationID, err = "", nil
			}
		}
		if organizationID == "" {
			userOrganizations, listErr := handlers.organizations.ListForUser(request.Context(), user.ID)
			if listErr != nil {
				err = listErr
			} else if len(userOrganizations) == 0 {
				http.Redirect(response, request, "/organizations/new", http.StatusSeeOther)
				return
			} else {
				organization = userOrganizations[0]
				handlers.setOrganizationCookie(response, organization.ID)
			}
		}
		if err != nil {
			handlers.logger.Error("resolve request organization", "request_id", RequestID(request.Context()), "error", err)
			http.Error(response, "resolve organization", http.StatusInternalServerError)
			return
		}
		store, err := handlers.tenants.OpenTenant(request.Context(), organization.ID)
		if err != nil {
			handlers.logger.Error("open request tenant", "request_id", RequestID(request.Context()), "organization_id", organization.ID, "error", err)
			http.Error(response, "open organization data", http.StatusServiceUnavailable)
			return
		}
		defer store.Close()
		ctx := context.WithValue(request.Context(), currentOrganizationContextKey{}, organization)
		ctx = context.WithValue(ctx, currentTenantStoreContextKey{}, store)
		next.ServeHTTP(response, request.WithContext(ctx))
	})
}

func currentOrganization(ctx context.Context) organizations.Organization {
	organization, _ := ctx.Value(currentOrganizationContextKey{}).(organizations.Organization)
	return organization
}

func currentTenantStore(ctx context.Context) *platformdb.TenantStore {
	store, _ := ctx.Value(currentTenantStoreContextKey{}).(*platformdb.TenantStore)
	return store
}
