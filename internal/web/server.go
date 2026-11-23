package web

import (
	"context"
	"database/sql"
	"embed"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/joewils/joeffl/internal/delegation"
	"github.com/joewils/joeffl/internal/documents"
	"github.com/joewils/joeffl/internal/identity"
	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/mcpserver"
	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

//go:embed templates/*.html static
var content embed.FS

type pageData struct {
	OrganizationID   string
	OrganizationName string
	CurrentTime      string
	UserName         string
	CSRFToken        string
	Organizations    []organizations.Organization
	Stats            inventory.DashboardStats
	CanViewLocations bool
}

type HealthChecker interface {
	Health(context.Context) error
}

type TenantStoreProvider interface {
	OpenTenant(context.Context, string) (*platformdb.TenantStore, error)
}

type MessageSender interface {
	Send(context.Context, string, string, string) error
}

type DemoSharer interface {
	ShareWithNewUser(context.Context, string) error
}

type Dependencies struct {
	HealthChecker         HealthChecker
	Logger                *slog.Logger
	Auth                  *identity.AuthService
	Organizations         *organizations.Service
	Collaboration         *organizations.CollaborationService
	Tenants               TenantStoreProvider
	DocumentObjects       documents.ObjectStore
	Mailer                MessageSender
	PublicBaseURL         string
	Form4473Key           []byte
	ExposeDevTokens       bool
	SecureCookies         bool
	DemoSharer            DemoSharer
	ControlDB             *sql.DB
	MCPEnabled            bool
	MCPMutationsEnabled   bool
	MCPFormsEnabled       bool
	StartBackground       func(func(context.Context))
	MCPClientID           string
	MCPClientName         string
	MCPRedirectURI        string
	MCPDCREnabled         bool
	MCPDCRMaxClients      int
	MCPDCRGlobalPerMinute int
}

func NewServer(dependencies Dependencies) http.Handler {
	if dependencies.Logger == nil {
		dependencies.Logger = slog.Default()
	}
	templates := template.Must(template.ParseFS(content, "templates/*.html"))
	staticFiles, err := fs.Sub(content, "static")
	if err != nil {
		panic(err)
	}

	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticFiles))))
	staticPage := func(templateName string) http.HandlerFunc {
		return func(response http.ResponseWriter, _ *http.Request) {
			response.Header().Set("Content-Type", "text/html; charset=utf-8")
			if err := templates.ExecuteTemplate(response, templateName, nil); err != nil {
				http.Error(response, "render page", http.StatusInternalServerError)
			}
		}
	}
	mux.HandleFunc("GET /privacy", staticPage("privacy"))
	mux.HandleFunc("GET /terms", staticPage("terms"))
	mux.HandleFunc("GET /security", staticPage("security"))
	mux.HandleFunc("GET /technology", staticPage("technology"))
	mux.HandleFunc("GET /preview", staticPage("preview"))
	registerMCPHelp(mux, templates, dependencies.MCPEnabled, dependencies.MCPDCREnabled)
	var mcpOAuth *delegation.OAuthServer
	if dependencies.MCPEnabled {
		if dependencies.ControlDB == nil || dependencies.Organizations == nil || dependencies.Tenants == nil {
			panic("MCP is enabled without its database and collection services")
		}
		issuer := strings.TrimRight(dependencies.PublicBaseURL, "/")
		oauth, err := delegation.NewOAuthServer(
			dependencies.ControlDB, issuer, issuer+"/mcp",
			dependencies.MCPClientID, dependencies.MCPClientName, dependencies.MCPRedirectURI,
			delegation.OAuthOptions{DCREnabled: dependencies.MCPDCREnabled, DCRMaxClients: dependencies.MCPDCRMaxClients, DCRGlobalPerMinute: dependencies.MCPDCRGlobalPerMinute},
		)
		if err != nil {
			panic("initialize MCP delegated authorization: " + err.Error())
		}
		mcpHandler, err := mcpserver.New(mcpserver.Dependencies{
			OAuth: oauth, Organizations: dependencies.Organizations, Tenants: dependencies.Tenants,
			DB: dependencies.ControlDB, Objects: dependencies.DocumentObjects, Mailer: dependencies.Mailer,
			Logger: dependencies.Logger, Form4473Key: dependencies.Form4473Key,
			MutationsEnabled: dependencies.MCPMutationsEnabled, FormsEnabled: dependencies.MCPFormsEnabled,
			PublicBaseURL: dependencies.PublicBaseURL,
		})
		if err != nil {
			panic("initialize MCP endpoint: " + err.Error())
		}
		mcpOAuth = oauth
		if dependencies.StartBackground != nil && dependencies.MCPMutationsEnabled && dependencies.Mailer != nil {
			dependencies.StartBackground(mcpHandler.RunNotificationOutbox)
		}
		for _, method := range []string{"GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"} {
			mux.Handle(method+" /mcp", mcpHandler)
			mux.Handle(method+" /mcp/", mcpHandler)
		}
		mux.Handle("POST /oauth/token", mcpHandler)
		mux.Handle("POST /oauth/revoke", mcpHandler)
		if dependencies.MCPDCREnabled {
			mux.Handle("POST /oauth/register", mcpHandler)
		}
		mux.Handle("GET /.well-known/oauth-protected-resource/mcp", mcpHandler)
		mux.Handle("GET /.well-known/oauth-authorization-server", mcpHandler)
	}
	mux.HandleFunc("GET /", func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/" {
			http.NotFound(response, request)
			return
		}
		response.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := templates.ExecuteTemplate(response, "welcome", nil); err != nil {
			http.Error(response, "render welcome page", http.StatusInternalServerError)
		}
	})
	dashboardHandler := http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := templates.ExecuteTemplate(response, "layout", newPageData()); err != nil {
			http.Error(response, "render page", http.StatusInternalServerError)
		}
	})
	statsHandler := http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := templates.ExecuteTemplate(response, "stats", newPageData()); err != nil {
			http.Error(response, "render statistics", http.StatusInternalServerError)
		}
	})
	if dependencies.Auth != nil && dependencies.Organizations != nil {
		authHandlers := newAuthHandlers(templates, dependencies)
		authHandlers.mcpOAuth = mcpOAuth
		authHandlers.register(mux)
		mux.Handle("GET /app", authHandlers.requireUser(authHandlers.requireTenant(http.HandlerFunc(authHandlers.dashboard))))
		mux.Handle("GET /app/dashboard/stats", authHandlers.requireUser(authHandlers.requireTenant(http.HandlerFunc(authHandlers.dashboardStats))))
		authHandlers.registerInventory(mux)
		authHandlers.registerReports(mux)
		if len(dependencies.Form4473Key) == 32 {
			authHandlers.registerForms4473(mux)
		}
		if dependencies.DocumentObjects != nil {
			authHandlers.registerDocuments(mux)
		}
		if mcpOAuth != nil {
			authHandlers.registerMCP(mux)
		}
	} else {
		mux.Handle("GET /app", dashboardHandler)
		mux.Handle("GET /app/dashboard/stats", statsHandler)
	}
	mux.HandleFunc("GET /healthz", func(response http.ResponseWriter, request *http.Request) {
		if dependencies.HealthChecker != nil {
			ctx, cancel := context.WithTimeout(request.Context(), 2*time.Second)
			defer cancel()
			if err := dependencies.HealthChecker.Health(ctx); err != nil {
				dependencies.Logger.Error("health check failed", "request_id", RequestID(ctx), "error", err)
				http.Error(response, "unavailable", http.StatusServiceUnavailable)
				return
			}
		}
		response.Header().Set("Content-Type", "text/plain; charset=utf-8")
		response.WriteHeader(http.StatusOK)
		_, _ = response.Write([]byte("ok\n"))
	})

	handler := securityHeaders(mux)
	handler = requestLogger(dependencies.Logger, handler)
	return requestID(handler)
}

func newPageData() pageData {
	return pageData{
		OrganizationName: "Demo FFL",
		CurrentTime:      time.Now().Format("Jan 2, 2006 3:04 PM"),
		CanViewLocations: true,
	}
}

const defaultSecurityPolicy = "default-src 'self'; font-src 'self' https://fonts.gstatic.com; style-src 'self' https://fonts.googleapis.com; script-src 'self' https://gc.zgo.at; connect-src 'self' https://joelog.goatcounter.com; img-src 'self' data: https://joelog.goatcounter.com; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Security-Policy", defaultSecurityPolicy)
		response.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		response.Header().Set("X-Content-Type-Options", "nosniff")
		response.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(response, request)
	})
}

// Only consent handlers call this, after validating this request's registration.
func setMCPConsentPolicy(response http.ResponseWriter, redirect string) {
	callback, err := delegation.ParseCallback(redirect)
	if err != nil {
		panic("validated OAuth callback is invalid")
	}
	callback.RawQuery, callback.ForceQuery = "", false
	response.Header().Set("Content-Security-Policy", defaultSecurityPolicy+" "+strings.ReplaceAll(callback.String(), ";", "%3B"))
	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("Referrer-Policy", "no-referrer")
}
