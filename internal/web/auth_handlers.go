package web

import (
	"bytes"
	"context"
	"errors"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/joewils/joeffl/internal/delegation"
	"github.com/joewils/joeffl/internal/documents"
	"github.com/joewils/joeffl/internal/identity"
	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
)

const sessionCookieName = "joeffl_session"
const organizationCookieName = "joeffl_organization"

type currentUserContextKey struct{}

type authHandlers struct {
	templates       *template.Template
	auth            *identity.AuthService
	organizations   *organizations.Service
	collaboration   *organizations.CollaborationService
	tenants         TenantStoreProvider
	documentObjects documents.ObjectStore
	mailer          MessageSender
	publicBaseURL   string
	form4473Key     []byte
	exposeDevTokens bool
	csrf            csrfProtection
	logger          *slog.Logger
	secureCookies   bool
	demoSharer      DemoSharer
	mcpOAuth        *delegation.OAuthServer
}

func (handlers *authHandlers) requireCanonicalMCPHost(next http.Handler) http.Handler {
	publicURL, err := url.Parse(handlers.publicBaseURL)
	if err != nil || publicURL.Host == "" {
		panic("MCP requires a valid canonical public host")
	}
	canonicalHost := strings.ToLower(publicURL.Host)
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if strings.ToLower(request.Host) != canonicalHost {
			http.NotFound(response, request)
			return
		}
		next.ServeHTTP(response, request)
	})
}

type authPageData struct {
	Title       string
	CSRFToken   string
	Error       string
	Email       string
	DisplayName string
	DemoSite    bool
}

type organizationPageData struct {
	CSRFToken   string
	Error       string
	DisplayName string
	Slug        string
	TimeZone    string
}

func newAuthHandlers(templates *template.Template, dependencies Dependencies) *authHandlers {
	return &authHandlers{
		templates:       templates,
		auth:            dependencies.Auth,
		organizations:   dependencies.Organizations,
		collaboration:   dependencies.Collaboration,
		tenants:         dependencies.Tenants,
		documentObjects: dependencies.DocumentObjects,
		mailer:          dependencies.Mailer,
		publicBaseURL:   dependencies.PublicBaseURL,
		form4473Key:     dependencies.Form4473Key,
		exposeDevTokens: dependencies.ExposeDevTokens,
		csrf:            csrfProtection{secureCookies: dependencies.SecureCookies},
		logger:          dependencies.Logger,
		secureCookies:   dependencies.SecureCookies,
		demoSharer:      dependencies.DemoSharer,
	}
}

func (handlers *authHandlers) register(mux *http.ServeMux) {
	mux.HandleFunc("GET /register", handlers.showRegister)
	mux.HandleFunc("POST /register", handlers.registerUser)
	mux.HandleFunc("GET /login", handlers.showLogin)
	mux.HandleFunc("POST /login", handlers.login)
	handlers.registerIdentityLifecycle(mux)
	mux.Handle("POST /logout", handlers.requireUser(http.HandlerFunc(handlers.logout)))
	mux.Handle("GET /organizations/new", handlers.requireUser(handlers.requireVerified(http.HandlerFunc(handlers.showOrganization))))
	mux.Handle("POST /organizations", handlers.requireUser(handlers.requireVerified(http.HandlerFunc(handlers.createOrganization))))
	mux.Handle("POST /organizations/switch", handlers.requireUser(handlers.requireVerified(http.HandlerFunc(handlers.switchOrganization))))
	if handlers.collaboration != nil {
		handlers.registerCollaboration(mux)
	}
}

func (handlers *authHandlers) showRegister(response http.ResponseWriter, request *http.Request) {
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	handlers.render(response, http.StatusOK, "register", authPageData{Title: "Create account", CSRFToken: token, DemoSite: handlers.demoSharer != nil})
}

func (handlers *authHandlers) registerUser(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 16<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	user, err := handlers.auth.Register(request.Context(), identity.RegistrationInput{
		Email:       request.PostFormValue("email"),
		DisplayName: request.PostFormValue("display_name"),
		Password:    request.PostFormValue("password"),
	})
	if err != nil {
		handlers.renderAuthError(response, request, "register", "Create account", err)
		return
	}
	if handlers.demoSharer != nil {
		if err := handlers.demoSharer.ShareWithNewUser(request.Context(), user.ID); err != nil {
			handlers.logger.Error("share demo collections", "request_id", RequestID(request.Context()), "error", err)
		}
	}
	if err := handlers.startSession(response, request, user.ID); err != nil {
		handlers.logger.Error("start registration session", "request_id", RequestID(request.Context()), "error", err)
		http.Error(response, "start session", http.StatusInternalServerError)
		return
	}
	verificationToken, err := handlers.deliverEmailVerification(request.Context(), user)
	if err != nil {
		handlers.logger.Error("deliver registration verification", "request_id", RequestID(request.Context()), "error", err)
	}
	http.Redirect(response, request, handlers.verificationRedirect(verificationToken), http.StatusSeeOther)
}

func (handlers *authHandlers) showLogin(response http.ResponseWriter, request *http.Request) {
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	handlers.render(response, http.StatusOK, "login", authPageData{Title: "Sign in", CSRFToken: token})
}

func (handlers *authHandlers) login(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 16<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	user, err := handlers.auth.AuthenticateWithMFA(request.Context(), request.PostFormValue("email"), request.PostFormValue("password"), request.PostFormValue("mfa_code"))
	if errors.Is(err, identity.ErrInvalidCredentials) {
		handlers.renderAuthError(response, request, "login", "Sign in", err)
		return
	}
	if err != nil {
		handlers.logger.Error("authenticate login", "request_id", RequestID(request.Context()), "error", err)
		http.Error(response, "sign in", http.StatusInternalServerError)
		return
	}
	if err := handlers.startSession(response, request, user.ID); err != nil {
		handlers.logger.Error("start login session", "request_id", RequestID(request.Context()), "error", err)
		http.Error(response, "start session", http.StatusInternalServerError)
		return
	}
	if !user.EmailVerifiedAt.Valid {
		http.Redirect(response, request, "/verify-email", http.StatusSeeOther)
		return
	}
	if resumed, err := handlers.resumeMCPAuthorization(response, request); err != nil {
		http.Error(response, err.Error(), http.StatusBadRequest)
		return
	} else if resumed {
		return
	}
	http.Redirect(response, request, "/app", http.StatusSeeOther)
}

func (handlers *authHandlers) logout(response http.ResponseWriter, request *http.Request) {
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	if cookie, err := request.Cookie(sessionCookieName); err == nil {
		if err := handlers.auth.RevokeSession(request.Context(), cookie.Value); err != nil && !errors.Is(err, identity.ErrInvalidSession) {
			handlers.logger.Error("revoke session", "request_id", RequestID(request.Context()), "error", err)
		}
	}
	handlers.clearSessionCookie(response)
	http.Redirect(response, request, "/login", http.StatusSeeOther)
}

func (handlers *authHandlers) showOrganization(response http.ResponseWriter, request *http.Request) {
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	handlers.render(response, http.StatusOK, "organization", organizationPageData{CSRFToken: token, TimeZone: "UTC"})
}

func (handlers *authHandlers) createOrganization(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 16<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	user := currentUser(request.Context())
	organization, err := handlers.organizations.Create(request.Context(), organizations.CreateInput{
		OwnerUserID: user.ID,
		DisplayName: request.PostFormValue("display_name"),
		Slug:        request.PostFormValue("slug"),
		TimeZone:    request.PostFormValue("time_zone"),
	})
	if err != nil {
		token, tokenErr := handlers.csrf.token(response, request)
		if tokenErr != nil {
			http.Error(response, "create form token", http.StatusInternalServerError)
			return
		}
		handlers.render(response, http.StatusUnprocessableEntity, "organization", organizationPageData{
			CSRFToken:   token,
			Error:       err.Error(),
			DisplayName: request.PostFormValue("display_name"),
			Slug:        request.PostFormValue("slug"),
			TimeZone:    request.PostFormValue("time_zone"),
		})
		return
	}
	store, err := handlers.tenants.OpenTenant(request.Context(), organization.ID)
	if err == nil {
		defer store.Close()
		var inventoryService *inventory.Service
		inventoryService, err = inventory.NewService(store, user.ID, organizations.RoleOwner)
		if err == nil {
			_, _, err = inventoryService.BootstrapPersonalCollection(request.Context())
		}
	}
	if err != nil {
		handlers.logger.Error("bootstrap personal collection", "request_id", RequestID(request.Context()), "organization_id", organization.ID, "error", err)
		http.Error(response, "initialize personal collection", http.StatusInternalServerError)
		return
	}
	handlers.setOrganizationCookie(response, organization.ID)
	http.Redirect(response, request, "/app/inventory", http.StatusSeeOther)
}

func (handlers *authHandlers) switchOrganization(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 16<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	user := currentUser(request.Context())
	organization, err := handlers.organizations.ForUser(request.Context(), user.ID, request.PostFormValue("organization_id"))
	if err != nil {
		http.Error(response, "forbidden", http.StatusForbidden)
		return
	}
	handlers.setOrganizationCookie(response, organization.ID)
	http.Redirect(response, request, "/app", http.StatusSeeOther)
}

func (handlers *authHandlers) dashboard(response http.ResponseWriter, request *http.Request) {
	if organizations.Role(currentOrganization(request.Context()).Role) == organizations.RoleInspector {
		http.Redirect(response, request, "/app/inspection", http.StatusSeeOther)
		return
	}
	user := currentUser(request.Context())
	userOrganizations, err := handlers.organizations.ListForUser(request.Context(), user.ID)
	if err != nil {
		handlers.logger.Error("list dashboard organizations", "request_id", RequestID(request.Context()), "error", err)
		http.Error(response, "load organizations", http.StatusInternalServerError)
		return
	}
	organization := currentOrganization(request.Context())
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	service, err := requestInventoryService(request)
	if err != nil {
		http.Error(response, "create inventory service", http.StatusInternalServerError)
		return
	}
	stats, err := service.DashboardStats(request.Context())
	if err != nil {
		handlers.logger.Error("load dashboard stats", "request_id", RequestID(request.Context()), "organization_id", organization.ID, "error", err)
		http.Error(response, "load inventory statistics", http.StatusInternalServerError)
		return
	}
	handlers.render(response, http.StatusOK, "layout", pageData{
		OrganizationID:   organization.ID,
		OrganizationName: organization.Label(),
		CurrentTime:      time.Now().Format("Jan 2, 2006 3:04 PM"),
		UserName:         user.DisplayName,
		CSRFToken:        token,
		Organizations:    userOrganizations,
		Stats:            stats,
		CanViewLocations: organizations.Role(organization.Role).CanViewLocations(),
	})
}

func (handlers *authHandlers) dashboardStats(response http.ResponseWriter, request *http.Request) {
	service, err := requestInventoryService(request)
	if err != nil {
		http.Error(response, "create inventory service", http.StatusInternalServerError)
		return
	}
	stats, err := service.DashboardStats(request.Context())
	if err != nil {
		handlers.logger.Error("refresh dashboard stats", "request_id", RequestID(request.Context()), "organization_id", currentOrganization(request.Context()).ID, "error", err)
		http.Error(response, "load inventory statistics", http.StatusInternalServerError)
		return
	}
	role := organizations.Role(currentOrganization(request.Context()).Role)
	handlers.render(response, http.StatusOK, "stats", pageData{Stats: stats, CanViewLocations: role.CanViewLocations()})
}

func (handlers *authHandlers) setOrganizationCookie(response http.ResponseWriter, organizationID string) {
	http.SetCookie(response, &http.Cookie{
		Name:     organizationCookieName,
		Value:    organizationID,
		Path:     "/",
		MaxAge:   int((30 * 24 * time.Hour).Seconds()),
		HttpOnly: true,
		Secure:   handlers.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})
}

func (handlers *authHandlers) clearOrganizationCookie(response http.ResponseWriter) {
	http.SetCookie(response, &http.Cookie{
		Name:     organizationCookieName,
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   handlers.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})
}

func (handlers *authHandlers) requireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		cookie, err := request.Cookie(sessionCookieName)
		if err != nil {
			handlers.redirectToLogin(response, request)
			return
		}
		host, err := requestHostname(request)
		if err != nil {
			http.Error(response, "invalid request host", http.StatusBadRequest)
			return
		}
		user, err := handlers.auth.AuthenticateSession(request.Context(), cookie.Value, host)
		if err != nil {
			handlers.clearSessionCookie(response)
			handlers.redirectToLogin(response, request)
			return
		}
		ctx := context.WithValue(request.Context(), currentUserContextKey{}, user)
		next.ServeHTTP(response, request.WithContext(ctx))
	})
}

func (handlers *authHandlers) requireVerified(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if !currentUser(request.Context()).EmailVerifiedAt.Valid {
			http.Redirect(response, request, "/verify-email", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(response, request)
	})
}

func (handlers *authHandlers) redirectToLogin(response http.ResponseWriter, request *http.Request) {
	if err := handlers.rememberMCPAuthorization(response, request); err != nil {
		http.Error(response, err.Error(), http.StatusBadRequest)
		return
	}
	if request.Header.Get("HX-Request") == "true" {
		response.Header().Set("HX-Redirect", "/login")
		response.WriteHeader(http.StatusUnauthorized)
		return
	}
	http.Redirect(response, request, "/login", http.StatusSeeOther)
}

func (handlers *authHandlers) startSession(response http.ResponseWriter, request *http.Request, userID string) error {
	host, err := requestHostname(request)
	if err != nil {
		return err
	}
	session, err := handlers.auth.StartSession(request.Context(), userID, host)
	if err != nil {
		return err
	}
	http.SetCookie(response, &http.Cookie{
		Name:     sessionCookieName,
		Value:    session.Token,
		Path:     "/",
		Expires:  session.ExpiresAt,
		MaxAge:   int(time.Until(session.ExpiresAt).Seconds()),
		HttpOnly: true,
		Secure:   handlers.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})
	handlers.clearOrganizationCookie(response)
	return nil
}

func (handlers *authHandlers) clearSessionCookie(response http.ResponseWriter) {
	http.SetCookie(response, &http.Cookie{
		Name:     sessionCookieName,
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   handlers.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})
}

func (handlers *authHandlers) renderAuthError(response http.ResponseWriter, request *http.Request, templateName, title string, err error) {
	token, tokenErr := handlers.csrf.token(response, request)
	if tokenErr != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	handlers.render(response, http.StatusUnprocessableEntity, templateName, authPageData{
		Title:       title,
		CSRFToken:   token,
		Error:       err.Error(),
		Email:       request.PostFormValue("email"),
		DisplayName: request.PostFormValue("display_name"),
		DemoSite:    handlers.demoSharer != nil && templateName == "register",
	})
}

func (handlers *authHandlers) render(response http.ResponseWriter, status int, templateName string, data any) {
	var output bytes.Buffer
	if err := handlers.templates.ExecuteTemplate(&output, templateName, data); err != nil {
		http.Error(response, "render page", http.StatusInternalServerError)
		return
	}
	response.Header().Set("Content-Type", "text/html; charset=utf-8")
	response.WriteHeader(status)
	_, _ = output.WriteTo(response)
}

func currentUser(ctx context.Context) identity.User {
	user, _ := ctx.Value(currentUserContextKey{}).(identity.User)
	return user
}

func requestHostname(request *http.Request) (string, error) {
	host := request.Host
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || strings.ContainsAny(host, "/@") {
		return "", errors.New("invalid request hostname")
	}
	return host, nil
}
