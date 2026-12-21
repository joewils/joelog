package adminweb

import (
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/joewils/joeffl/internal/administration"
	"github.com/joewils/joeffl/internal/entitlements"
)

//go:embed templates/*.html static
var content embed.FS

const adminSessionCookie = "joeffl_admin_session"

type principalContextKey struct{}
type requestIDContextKey struct{}

type MessageSender interface {
	Send(context.Context, string, string, string) error
}

type Dependencies struct {
	Service          *administration.Service
	Logger           *slog.Logger
	Mailer           MessageSender
	PublicBaseURL    string
	SecureCookies    bool
	MutationsEnabled bool
}

type handlers struct {
	service          *administration.Service
	templates        *template.Template
	logger           *slog.Logger
	mailer           MessageSender
	publicBaseURL    string
	secureCookies    bool
	mutationsEnabled bool
	csrf             csrfProtection
	limiter          *rateLimiter
}

type pageData struct {
	Title            string
	CSRFToken        string
	Error            string
	Notice           string
	Query            string
	FilterStatus     string
	NextBefore       string
	NextBeforeID     string
	ReturnTo         string
	Principal        administration.Principal
	Dashboard        administration.Dashboard
	Users            []administration.UserSummary
	User             *administration.UserDetail
	Organizations    []administration.OrganizationSummary
	Organization     *administration.OrganizationDetail
	Events           []administration.AuditEvent
	Plans            []entitlements.Plan
	PlanStatuses     []string
	MutationsEnabled bool
}

func NewServer(dependencies Dependencies) http.Handler {
	if dependencies.Service == nil {
		panic("administration service is required")
	}
	if dependencies.Logger == nil {
		dependencies.Logger = slog.Default()
	}
	templates := template.Must(template.New("admin").Funcs(template.FuncMap{
		"maskEmail":  maskEmail,
		"humanBytes": humanBytes,
		"shortID": func(value string) string {
			if len(value) > 12 {
				return value[:12]
			}
			return value
		},
	}).ParseFS(content, "templates/*.html"))
	staticFiles, err := fs.Sub(content, "static")
	if err != nil {
		panic(err)
	}
	handlers := &handlers{
		service: dependencies.Service, templates: templates, logger: dependencies.Logger,
		mailer: dependencies.Mailer, publicBaseURL: strings.TrimRight(dependencies.PublicBaseURL, "/"),
		secureCookies: dependencies.SecureCookies, mutationsEnabled: dependencies.MutationsEnabled,
		csrf: csrfProtection{secure: dependencies.SecureCookies}, limiter: newRateLimiter(),
	}
	mux := http.NewServeMux()
	mux.Handle("GET /admin/static/", http.StripPrefix("/admin/static/", http.FileServer(http.FS(staticFiles))))
	mux.HandleFunc("GET /admin/login", handlers.showLogin)
	mux.HandleFunc("POST /admin/login", handlers.login)
	mux.Handle("GET /admin/reauth", handlers.requireAdmin(http.HandlerFunc(handlers.showReauthenticate)))
	mux.Handle("POST /admin/reauth", handlers.requireAdmin(http.HandlerFunc(handlers.reauthenticate)))
	mux.Handle("POST /admin/logout", handlers.requireAdmin(http.HandlerFunc(handlers.logout)))
	mux.Handle("GET /admin", handlers.requireAdmin(http.HandlerFunc(handlers.dashboard)))
	mux.Handle("GET /admin/users", handlers.requireAdmin(http.HandlerFunc(handlers.users)))
	mux.Handle("GET /admin/users/{userID}", handlers.requireAdmin(http.HandlerFunc(handlers.user)))
	mux.Handle("POST /admin/users/{userID}/suspend", handlers.mutation(http.HandlerFunc(handlers.suspendUser)))
	mux.Handle("POST /admin/users/{userID}/reactivate", handlers.mutation(http.HandlerFunc(handlers.reactivateUser)))
	mux.Handle("POST /admin/users/{userID}/sessions/revoke", handlers.mutation(http.HandlerFunc(handlers.revokeUserSessions)))
	mux.Handle("POST /admin/users/{userID}/recovery", handlers.mutation(http.HandlerFunc(handlers.requestRecovery)))
	mux.Handle("POST /admin/users/{userID}/plan", handlers.mutation(http.HandlerFunc(handlers.setUserPlan)))
	mux.Handle("GET /admin/organizations", handlers.requireAdmin(http.HandlerFunc(handlers.organizations)))
	mux.Handle("GET /admin/organizations/{organizationID}", handlers.requireAdmin(http.HandlerFunc(handlers.organization)))
	mux.Handle("POST /admin/organizations/{organizationID}/suspend", handlers.mutation(http.HandlerFunc(handlers.suspendOrganization)))
	mux.Handle("POST /admin/organizations/{organizationID}/reactivate", handlers.mutation(http.HandlerFunc(handlers.reactivateOrganization)))
	mux.Handle("POST /admin/organizations/{organizationID}/provision", handlers.mutation(http.HandlerFunc(handlers.retryProvisioning)))
	mux.Handle("POST /admin/organizations/{organizationID}/reconcile-usage", handlers.mutation(http.HandlerFunc(handlers.reconcileUsage)))
	mux.Handle("GET /admin/audit", handlers.requireAdmin(http.HandlerFunc(handlers.audit)))

	var handler http.Handler = mux
	handler = handlers.requestLimit(handler)
	handler = securityHeaders(handlers.secureCookies, handler)
	handler = requestID(handler)
	return handler
}

func (handlers *handlers) mutation(next http.Handler) http.Handler {
	return handlers.requireAdmin(handlers.requireRecent(handlers.requireMutations(next)))
}

func (handlers *handlers) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		cookie, err := request.Cookie(handlers.sessionCookieName())
		if err != nil {
			handlers.redirectToLogin(response, request)
			return
		}
		host, err := requestHostname(request)
		if err != nil {
			http.Error(response, "invalid request host", http.StatusBadRequest)
			return
		}
		principal, err := handlers.service.AuthenticateSession(request.Context(), cookie.Value, host)
		if err != nil {
			handlers.clearSessionCookie(response)
			handlers.redirectToLogin(response, request)
			return
		}
		ctx := context.WithValue(request.Context(), principalContextKey{}, principal)
		next.ServeHTTP(response, request.WithContext(ctx))
	})
}

func (handlers *handlers) requireRecent(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if err := handlers.service.RequireRecentAuthentication(currentPrincipal(request.Context())); err != nil {
			returnTo := mutationReturnTo(request)
			http.Redirect(response, request, "/admin/reauth?return_to="+url.QueryEscape(returnTo), http.StatusSeeOther)
			return
		}
		next.ServeHTTP(response, request)
	})
}

func mutationReturnTo(request *http.Request) string {
	if userID := request.PathValue("userID"); userID != "" {
		return "/admin/users/" + url.PathEscape(userID)
	}
	if organizationID := request.PathValue("organizationID"); organizationID != "" {
		return "/admin/organizations/" + url.PathEscape(organizationID)
	}
	return "/admin"
}

func (handlers *handlers) requireMutations(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if !handlers.mutationsEnabled {
			http.Error(response, "administration changes are disabled", http.StatusServiceUnavailable)
			return
		}
		if !handlers.limiter.allow("mutation:"+remoteAddress(request), 30, time.Minute) {
			http.Error(response, "too many requests", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(response, request)
	})
}

func (handlers *handlers) requestLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if !handlers.limiter.allow("request:"+remoteAddress(request), 240, time.Minute) {
			http.Error(response, "too many requests", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(response, request)
	})
}

func (handlers *handlers) render(response http.ResponseWriter, status int, templateName string, data pageData) {
	data.MutationsEnabled = handlers.mutationsEnabled
	var output bytes.Buffer
	if err := handlers.templates.ExecuteTemplate(&output, templateName, data); err != nil {
		handlers.logger.Error("render administration page", "error", err)
		http.Error(response, "render administration page", http.StatusInternalServerError)
		return
	}
	response.Header().Set("Content-Type", "text/html; charset=utf-8")
	response.WriteHeader(status)
	_, _ = output.WriteTo(response)
}

func (handlers *handlers) token(response http.ResponseWriter, request *http.Request) (string, bool) {
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return "", false
	}
	return token, true
}

func (handlers *handlers) validateForm(response http.ResponseWriter, request *http.Request) bool {
	request.Body = http.MaxBytesReader(response, request.Body, 32<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return false
	}
	return true
}

func (handlers *handlers) sessionCookieName() string {
	if handlers.secureCookies {
		return "__Host-joeffl_admin_session"
	}
	return adminSessionCookie
}

func (handlers *handlers) clearSessionCookie(response http.ResponseWriter) {
	http.SetCookie(response, &http.Cookie{
		Name: handlers.sessionCookieName(), Path: "/", MaxAge: -1, HttpOnly: true,
		Secure: handlers.secureCookies, SameSite: http.SameSiteStrictMode,
	})
}

func (handlers *handlers) redirectToLogin(response http.ResponseWriter, request *http.Request) {
	returnTo := request.URL.Path
	if returnTo == "/admin/login" {
		returnTo = "/admin"
	}
	http.Redirect(response, request, "/admin/login?return_to="+url.QueryEscape(returnTo), http.StatusSeeOther)
}

func currentPrincipal(ctx context.Context) administration.Principal {
	principal, _ := ctx.Value(principalContextKey{}).(administration.Principal)
	return principal
}

func requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		buffer := make([]byte, 16)
		if _, err := rand.Read(buffer); err != nil {
			http.Error(response, "create request ID", http.StatusInternalServerError)
			return
		}
		id := hex.EncodeToString(buffer)
		response.Header().Set("X-Request-ID", id)
		ctx := context.WithValue(request.Context(), requestIDContextKey{}, id)
		next.ServeHTTP(response, request.WithContext(ctx))
	})
}

func currentRequestID(ctx context.Context) string {
	id, _ := ctx.Value(requestIDContextKey{}).(string)
	return id
}

func securityHeaders(secure bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		response.Header().Set("Referrer-Policy", "no-referrer")
		response.Header().Set("X-Content-Type-Options", "nosniff")
		response.Header().Set("X-Frame-Options", "DENY")
		response.Header().Set("Cache-Control", "no-store")
		if secure {
			response.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(response, request)
	})
}

func requestHostname(request *http.Request) (string, error) {
	host := request.Host
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || strings.ContainsAny(host, "/@") {
		return "", errors.New("invalid request hostname")
	}
	return host, nil
}

func remoteAddress(request *http.Request) string {
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err == nil {
		return host
	}
	return request.RemoteAddr
}

func safeReturnTo(value string) string {
	if strings.HasPrefix(value, "/admin") && !strings.HasPrefix(value, "//") && !strings.ContainsAny(value, "\r\n") {
		return value
	}
	return "/admin"
}

func maskEmail(value string) string {
	at := strings.LastIndex(value, "@")
	if at < 1 {
		return value
	}
	local := value[:at]
	if len(local) > 2 {
		local = local[:2]
	}
	return local + "***" + value[at:]
}

func humanBytes(value int64) string {
	const unit = int64(1024)
	if value < unit {
		return fmt.Sprintf("%d B", value)
	}
	if value < unit*unit {
		return fmt.Sprintf("%.1f KB", float64(value)/float64(unit))
	}
	if value < unit*unit*unit {
		return fmt.Sprintf("%.1f MB", float64(value)/float64(unit*unit))
	}
	return fmt.Sprintf("%.1f GB", float64(value)/float64(unit*unit*unit))
}
