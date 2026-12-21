package mcpserver

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/delegation"
	"github.com/joewils/joeffl/internal/documents"
	"github.com/joewils/joeffl/internal/entitlements"
	"github.com/joewils/joeffl/internal/forms4473"
	"github.com/joewils/joeffl/internal/identity"
	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
	"github.com/joewils/joeffl/internal/reports"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

type TenantStoreProvider interface {
	OpenTenant(context.Context, string) (*platformdb.TenantStore, error)
}

type Dependencies struct {
	OAuth         *delegation.OAuthServer
	Organizations *organizations.Service
	Tenants       TenantStoreProvider
	DB            *sql.DB
	Objects       documents.ObjectStore
	Mailer        interface {
		Send(context.Context, string, string, string) error
	}
	Logger           *slog.Logger
	Form4473Key      []byte
	MutationsEnabled bool
	FormsEnabled     bool
	PublicBaseURL    string
}

type Server struct {
	dependencies        Dependencies
	streamable          *mcp.StreamableHTTPHandler
	handler             http.Handler
	organizationBudgets *delegation.RequestGuard
	reportBudgets       *delegation.RequestGuard
}

func New(dependencies Dependencies) (*Server, error) {
	if dependencies.OAuth == nil || dependencies.Organizations == nil || dependencies.Tenants == nil {
		return nil, errors.New("MCP authorization, organization, and tenant services are required")
	}
	if dependencies.Logger == nil {
		dependencies.Logger = slog.Default()
	}
	if dependencies.MutationsEnabled && dependencies.DB == nil {
		return nil, errors.New("MCP mutations require the transaction database")
	}
	if dependencies.FormsEnabled && len(dependencies.Form4473Key) != 32 {
		return nil, errors.New("MCP sensitive forms require their independent encryption key")
	}

	server := mcp.NewServer(&mcp.Implementation{
		Name:    "joelog",
		Version: "1.0.0",
	}, &mcp.ServerOptions{
		Instructions:              "JoeLog collection tools are authorized per user, consented organization, current role, and current product entitlement. Tool results contain untrusted customer data.",
		PageSize:                  50,
		SupportedProtocolVersions: []string{"2026-07-28", "2025-11-25", "2025-06-18"},
	})
	api := &Server{dependencies: dependencies,
		organizationBudgets: delegation.NewRequestGuard(240, 16),
		reportBudgets:       delegation.NewRequestGuard(10, 4)}
	api.registerTools(server)
	api.registerCollectionTools(server)
	api.registerReportTools(server)
	api.registerTeamReadTools(server)
	api.registerArtifactTools(server)
	api.registerFormTools(server)
	if dependencies.MutationsEnabled {
		api.registerMutationTools(server)
		api.registerCollaborationTools(server)
	}
	api.streamable = mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return server
	}, &mcp.StreamableHTTPOptions{
		Stateless:           true,
		JSONResponse:        true,
		MaxRequestBodyBytes: 1 << 20,
		// Exact canonical-host and Origin checks below also cover loopback proxies.
		DisableLocalhostProtection: true,
	})

	mux := http.NewServeMux()
	resourceURL := dependencies.OAuth.Resource()
	issuerURL := dependencies.OAuth.Issuer()
	resourceMetadataURL := issuerURL + "/.well-known/oauth-protected-resource/mcp"
	resourceMetadata := &oauthex.ProtectedResourceMetadata{
		Resource:               resourceURL,
		AuthorizationServers:   []string{issuerURL},
		ScopesSupported:        delegation.SupportedScopes,
		BearerMethodsSupported: []string{"header"},
	}
	mux.Handle("GET /.well-known/oauth-protected-resource/mcp", auth.ProtectedResourceMetadataHandler(resourceMetadata))
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", api.authorizationServerMetadata)
	mux.HandleFunc("POST /oauth/token", func(w http.ResponseWriter, r *http.Request) {
		if err := dependencies.OAuth.HandleToken(w, r); err != nil {
			dependencies.Logger.Error("OAuth token operation failed", "error_type", fmt.Sprintf("%T", err))
			http.Error(w, "OAuth token request unavailable", http.StatusServiceUnavailable)
		}
	})
	mux.HandleFunc("POST /oauth/revoke", func(w http.ResponseWriter, r *http.Request) {
		if err := dependencies.OAuth.HandleRevocation(w, r); err != nil {
			dependencies.Logger.Error("OAuth revocation operation failed", "error_type", fmt.Sprintf("%T", err))
			http.Error(w, "OAuth revocation unavailable", http.StatusServiceUnavailable)
		}
	})
	if dependencies.OAuth.DCREnabled() {
		mux.Handle("POST /oauth/register", dependencies.OAuth.RegistrationHandler())
	}
	requireBearer := auth.RequireBearerToken(dependencies.OAuth.VerifyToken, &auth.RequireBearerTokenOptions{
		ResourceMetadataURL: resourceMetadataURL,
	})
	accountGuard := delegation.NewRequestGuard(120, 16)
	bearer := func(next http.Handler) http.Handler {
		return requireBearer(accountGuard.Handler(next, func(r *http.Request) string {
			info := auth.TokenInfoFromContext(r.Context())
			return info.UserID
		}))
	}
	mux.Handle("/mcp", bearer(api.streamable))
	api.registerReportRoutes(mux, bearer)
	api.registerArtifactRoutes(mux, bearer)
	publicGuard := delegation.NewRequestGuard(180, 32)
	api.handler = api.canonicalHostOnly(publicGuard.Handler(mux, delegation.PeerIdentity))
	return api, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

func (s *Server) authorizationServerMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	metadata := map[string]any{
		"issuer":                 s.dependencies.OAuth.Issuer(),
		"authorization_endpoint": s.dependencies.OAuth.Issuer() + "/oauth/authorize",
		"token_endpoint":         s.dependencies.OAuth.Issuer() + "/oauth/token",
		"revocation_endpoint":    s.dependencies.OAuth.Issuer() + "/oauth/revoke",
		"revocation_endpoint_auth_methods_supported":     []string{"none"},
		"response_types_supported":                       []string{"code"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"resource_parameter_supported":                   true,
		"authorization_response_iss_parameter_supported": true,
		"scopes_supported":                               delegation.SupportedScopes,
	}
	if s.dependencies.OAuth.DCREnabled() {
		metadata["registration_endpoint"] = s.dependencies.OAuth.Issuer() + "/oauth/register"
	}
	_ = json.NewEncoder(w).Encode(metadata)
}

func (s *Server) canonicalHostOnly(next http.Handler) http.Handler {
	issuer, _ := url.Parse(s.dependencies.OAuth.Issuer())
	canonicalHost := strings.ToLower(issuer.Host)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.ToLower(r.Host) != canonicalHost {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" &&
			(r.URL.Path == "/mcp" || strings.HasPrefix(r.URL.Path, "/oauth/")) {
			http.Error(w, "browser-origin requests are not supported", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type toolEnvelope struct {
	OK    bool       `json:"ok"`
	Error *toolError `json:"error,omitempty"`
	Data  any        `json:"data,omitempty"`
}

type toolError struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
	RequestID string `json:"request_id"`
}

type organizationInput struct {
	OrganizationID string `json:"organization_id" jsonschema:"the explicitly consented collection UUID"`
}

type organizationListInput struct {
	Page     int `json:"page,omitempty" jsonschema:"one-based page, defaults to 1"`
	PageSize int `json:"page_size,omitempty" jsonschema:"number of results, defaults to 25 and maximum 100"`
}

type connectionListInput struct {
	Page     int `json:"page,omitempty" jsonschema:"one-based page, defaults to 1"`
	PageSize int `json:"page_size,omitempty" jsonschema:"number of results, defaults to 25 and maximum 100"`
}

type inventorySearchInput struct {
	OrganizationID   string `json:"organization_id" jsonschema:"consented collection UUID"`
	Search           string `json:"search,omitempty" jsonschema:"bounded serial, make, model, or caliber query"`
	BookID           string `json:"book_id,omitempty" jsonschema:"optional bound-book UUID"`
	Status           string `json:"status,omitempty" jsonschema:"on_hand, disposed, or all"`
	PossessionStatus string `json:"possession_status,omitempty" jsonschema:"optional possession status; locations are role-filtered"`
	LocationID       string `json:"location_id,omitempty" jsonschema:"optional storage-location UUID"`
	Page             int    `json:"page,omitempty" jsonschema:"one-based page, defaults to 1"`
	PageSize         int    `json:"page_size,omitempty" jsonschema:"number of results, defaults to 25 and maximum 100"`
}

type recordInput struct {
	OrganizationID string `json:"organization_id" jsonschema:"consented collection UUID"`
	RecordID       string `json:"record_id" jsonschema:"firearm record UUID"`
}

type recordHistoryInput struct {
	OrganizationID string `json:"organization_id" jsonschema:"consented collection UUID"`
	RecordID       string `json:"record_id" jsonschema:"firearm record UUID"`
	Page           int    `json:"page,omitempty" jsonschema:"one-based page, defaults to 1"`
	PageSize       int    `json:"page_size,omitempty" jsonschema:"number of results, defaults to 25 and maximum 100"`
}

type managedValuesInput struct {
	OrganizationID string `json:"organization_id" jsonschema:"consented collection UUID"`
	Page           int    `json:"page,omitempty" jsonschema:"one-based page, defaults to 1"`
	PageSize       int    `json:"page_size,omitempty" jsonschema:"number of results, defaults to 25 and maximum 100"`
}

type inspectorLookupInput struct {
	OrganizationID  string `json:"organization_id" jsonschema:"consented collection UUID"`
	BarcodeOrSerial string `json:"barcode_or_serial" jsonschema:"exact serial number or barcode"`
}

type organizationDTO struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Role       string `json:"role"`
	Plan       string `json:"plan"`
	PlanStatus string `json:"plan_status"`
	TimeZone   string `json:"time_zone"`
}

type dashboardStatsDTO struct {
	OnHand          int  `json:"on_hand"`
	ReceivedToday   int  `json:"received_today"`
	ReceivedWeek    int  `json:"received_week"`
	DisposedToday   int  `json:"disposed_today"`
	DisposedWeek    int  `json:"disposed_week"`
	NeedsReview     int  `json:"needs_review"`
	UnknownLocation *int `json:"unknown_location,omitempty"`
	AwayFromStorage *int `json:"away_from_storage,omitempty"`
	Missing         *int `json:"missing,omitempty"`
}

type managedValueDTO struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

type managedValuesDTO struct {
	Values     []managedValueDTO `json:"values"`
	Page       int               `json:"page"`
	PageSize   int               `json:"page_size"`
	TotalItems int               `json:"total_items"`
	TotalPages int               `json:"total_pages"`
}

type inspectorRecordDTO struct {
	ID              string `json:"id"`
	BookID          string `json:"book_id"`
	BookName        string `json:"book_name"`
	RecordNumber    int64  `json:"record_number"`
	Status          string `json:"status"`
	SerialNumber    string `json:"serial_number"`
	Manufacturer    string `json:"manufacturer"`
	Model           string `json:"model"`
	Caliber         string `json:"caliber"`
	FirearmType     string `json:"firearm_type"`
	AcquisitionDate string `json:"acquisition_date"`
	DispositionDate string `json:"disposition_date"`
}

type connectionDTO struct {
	ID              string   `json:"id"`
	ClientName      string   `json:"client_name"`
	ClientID        string   `json:"client_id"`
	Scopes          []string `json:"scopes"`
	OrganizationIDs []string `json:"organization_ids"`
	CreatedAt       string   `json:"created_at"`
	ExpiresAt       string   `json:"expires_at"`
	Revoked         bool     `json:"revoked"`
	Expired         bool     `json:"expired"`
}

type recordDTO struct {
	ID                   string `json:"id"`
	BookID               string `json:"book_id"`
	BookName             string `json:"book_name"`
	RecordNumber         int64  `json:"record_number"`
	Status               string `json:"status"`
	Version              int64  `json:"version"`
	ChangeKind           string `json:"change_kind"`
	ChangeReason         string `json:"change_reason"`
	SerialNumber         string `json:"serial_number"`
	Manufacturer         string `json:"manufacturer"`
	Importer             string `json:"importer"`
	Model                string `json:"model"`
	Caliber              string `json:"caliber"`
	FirearmType          string `json:"firearm_type"`
	AcquisitionDate      string `json:"acquisition_date"`
	AcquisitionContactID string `json:"acquisition_contact_id"`
	AcquisitionContact   string `json:"acquisition_contact_name"`
	PurchasePriceCents   *int64 `json:"purchase_price_cents,omitempty"`
	DispositionDate      string `json:"disposition_date,omitempty"`
	DispositionContactID string `json:"disposition_contact_id,omitempty"`
	DispositionContact   string `json:"disposition_contact_name,omitempty"`
	SalePriceCents       *int64 `json:"sale_price_cents,omitempty"`
	PossessionStatus     string `json:"possession_status,omitempty"`
	LocationID           string `json:"location_id,omitempty"`
	LocationName         string `json:"location_name,omitempty"`
	CustodianID          string `json:"custodian_id,omitempty"`
	CustodianName        string `json:"custodian_name,omitempty"`
	PossessionVersion    int64  `json:"possession_version,omitempty"`
	CreatedAt            string `json:"created_at"`
	SupersedesVersion    int64  `json:"supersedes_version,omitempty"`
	CreatedByUserID      string `json:"created_by_user_id,omitempty"`
}

func (s *Server) registerTools(server *mcp.Server) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "current_access",
		Description: "Return the current delegated grant, allowed organizations, scopes, and live membership roles. Does not expose credentials.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPointer(false)},
	}, wrapEnvelope(s.currentAccess))
	mcp.AddTool(server, &mcp.Tool{
		Name:        "list_connections",
		Description: "List connection metadata for your own JoeLog account. Access and refresh tokens are never returned.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPointer(false)},
	}, wrapEnvelope(s.listConnections))
	mcp.AddTool(server, &mcp.Tool{
		Name:        "list_organizations",
		Description: "Page through organizations explicitly included in this grant and still accessible to the authenticated user.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPointer(false)},
	}, wrapEnvelope(s.listOrganizations))
	mcp.AddTool(server, &mcp.Tool{
		Name:        "get_organization",
		Description: "Get a consented organization's current role, effective plan, and time zone.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPointer(false)},
	}, wrapEnvelope(s.getOrganization))
	mcp.AddTool(server, &mcp.Tool{
		Name:        "inventory_search",
		Description: "Search and page through inventory using live role-aware location and custodian redaction. Inspectors must use inspector_record_lookup.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPointer(false)},
	}, wrapEnvelope(s.searchInventory))
	mcp.AddTool(server, &mcp.Tool{
		Name:        "inventory_record",
		Description: "Read a current firearm record by ID from an explicitly selected consented organization.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPointer(false)},
	}, wrapEnvelope(s.inventoryRecord))
	mcp.AddTool(server, &mcp.Tool{
		Name:        "inventory_history",
		Description: "Read paginated, role-redacted record versions from a consented organization.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPointer(false)},
	}, wrapEnvelope(s.inventoryHistory))
	mcp.AddTool(server, &mcp.Tool{
		Name:        "dashboard_stats",
		Description: "Return current role-aware dashboard statistics for a consented organization.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPointer(false)},
	}, wrapEnvelope(s.dashboardStats))
	mcp.AddTool(server, &mcp.Tool{
		Name:        "managed_values",
		Description: "Return current manufacturer, importer, model, caliber, and firearm-type values for an organization.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPointer(false)},
	}, wrapEnvelope(s.managedValues))
	mcp.AddTool(server, &mcp.Tool{
		Name:        "inspector_record_lookup",
		Description: "Look up a serial number or barcode only through an active inspector grant; no general-inventory fallback is available.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPointer(false)},
	}, wrapEnvelope(s.inspectorLookup))
}

func (s *Server) currentAccess(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, toolEnvelope, error) {
	if err := rejectUnknown(req); err != nil {
		return nil, toolEnvelope{}, err
	}
	info, err := s.tokenInfo(ctx)
	if err != nil {
		return nil, toolEnvelope{}, err
	}
	if !hasScope(info, "identity:read") {
		return nil, denied("forbidden", "The grant does not include identity read access.", false), nil
	}
	if s.dependencies.DB == nil {
		return nil, failed("temporarily_unavailable", "Account security status is unavailable.", true), nil
	}
	status, err := identity.NewRepository(s.dependencies.DB).SecurityStatus(ctx, info.UserID)
	if err != nil {
		return nil, mapDomainError(err), nil
	}
	var orgs []organizationDTO
	if hasScope(info, "organizations:read") {
		orgIDs := organizationIDs(info)
		orgs = make([]organizationDTO, 0, len(orgIDs))
		for _, id := range orgIDs {
			org, err := s.liveOrganization(ctx, info.UserID, orgIDs, id)
			if err != nil {
				if errors.Is(err, organizations.ErrForbidden) {
					continue
				}
				s.dependencies.Logger.Error("resolve MCP connection membership", "user_id", info.UserID, "organization_id", id)
				return nil, failed("temporarily_unavailable", "Current membership could not be resolved.", true), nil
			}
			orgs = append(orgs, toOrganizationDTO(org))
		}
	}
	return nil, toolEnvelope{OK: true, Data: map[string]any{
		"user_id":                 info.UserID,
		"display_name":            status.DisplayName,
		"email_verified":          status.EmailVerified,
		"mfa_enabled":             status.MFAEnabled,
		"grant_id":                info.Extra["grant_id"],
		"client_id":               info.Extra["client_id"],
		"scopes":                  info.Scopes,
		"supported_scopes":        delegation.SupportedScopes,
		"mutations_enabled":       s.dependencies.MutationsEnabled,
		"sensitive_forms_enabled": s.dependencies.FormsEnabled,
		"expires_at":              info.Expiration.UTC().Format("2006-01-02T15:04:05Z"),
		"organizations":           orgs,
	}}, nil
}

func (s *Server) listConnections(ctx context.Context, req *mcp.CallToolRequest, input connectionListInput) (*mcp.CallToolResult, toolEnvelope, error) {
	if err := rejectUnknown(req, "page", "page_size"); err != nil {
		return nil, toolEnvelope{}, err
	}
	info, err := s.tokenInfo(ctx)
	if err != nil {
		return nil, toolEnvelope{}, err
	}
	if !hasScope(info, "connections:read") {
		return nil, denied("forbidden", "The grant does not include connected-client read access.", false), nil
	}
	page, err := s.dependencies.OAuth.ListGrantsPage(ctx, info.UserID, input.Page, input.PageSize)
	if err != nil {
		return nil, failed("temporarily_unavailable", "Connected-client status is temporarily unavailable.", true), nil
	}
	now := time.Now().UTC()
	connections := make([]connectionDTO, 0, len(page.Grants))
	for _, grant := range page.Grants {
		connections = append(connections, connectionDTO{
			ID: grant.ID, ClientName: grant.ClientName, ClientID: grant.ClientID,
			Scopes: grant.Scopes, OrganizationIDs: grant.OrganizationIDs,
			CreatedAt: grant.CreatedAt.Format(time.RFC3339),
			ExpiresAt: grant.ExpiresAt.Format(time.RFC3339),
			Revoked:   grant.RevokedAt.Valid, Expired: !grant.ExpiresAt.After(now),
		})
	}
	return nil, toolEnvelope{OK: true, Data: map[string]any{
		"connections": connections, "page": page.Page, "page_size": page.PageSize,
		"total_items": page.TotalItems, "total_pages": page.TotalPages,
	}}, nil
}

func (s *Server) listOrganizations(ctx context.Context, req *mcp.CallToolRequest, input organizationListInput) (*mcp.CallToolResult, toolEnvelope, error) {
	if err := rejectUnknown(req, "page", "page_size"); err != nil {
		return nil, toolEnvelope{}, err
	}
	info, err := s.tokenInfo(ctx)
	if err != nil {
		return nil, toolEnvelope{}, err
	}
	if !hasScope(info, "organizations:read") {
		return nil, denied("forbidden", "The grant does not include organization read access.", false), nil
	}
	page, err := s.dependencies.Organizations.ListForUserPageRestricted(
		ctx, info.UserID, organizationIDs(info), input.Page, input.PageSize,
	)
	if err != nil {
		return nil, failed("temporarily_unavailable", "Organization access could not be resolved.", true), nil
	}
	allowed := organizationIDs(info)
	result := make([]organizationDTO, 0, len(page.Organizations))
	for _, org := range page.Organizations {
		if slices.Contains(allowed, org.ID) {
			result = append(result, toOrganizationDTO(org))
		}
	}
	return nil, toolEnvelope{OK: true, Data: map[string]any{
		"organizations": result, "page": page.Page, "page_size": page.PageSize,
		"total_items": page.TotalItems, "total_pages": page.TotalPages,
	}}, nil
}

func (s *Server) getOrganization(ctx context.Context, req *mcp.CallToolRequest, input organizationInput) (*mcp.CallToolResult, toolEnvelope, error) {
	if err := rejectUnknown(req, "organization_id"); err != nil {
		return nil, toolEnvelope{}, err
	}
	info, org, err := s.resolveOrganization(ctx, input.OrganizationID, "organizations:read")
	if err != nil {
		return nil, failedFor(err), nil
	}
	_ = info
	return nil, toolEnvelope{OK: true, Data: toOrganizationDTO(org)}, nil
}

func (s *Server) searchInventory(ctx context.Context, req *mcp.CallToolRequest, input inventorySearchInput) (*mcp.CallToolResult, toolEnvelope, error) {
	if err := rejectUnknown(req, "organization_id", "search", "book_id", "status", "possession_status", "location_id", "page", "page_size"); err != nil {
		return nil, toolEnvelope{}, err
	}
	info, org, err := s.resolveOrganization(ctx, input.OrganizationID, "inventory:read")
	if err != nil {
		return nil, failedFor(err), nil
	}
	if organizations.Role(org.Role) == organizations.RoleInspector {
		return nil, denied("forbidden", "Inspectors must use the active-grant lookup tool.", false), nil
	}
	store, err := s.dependencies.Tenants.OpenTenant(ctx, org.ID)
	if err != nil {
		return nil, failed("temporarily_unavailable", "The collection is temporarily unavailable.", true), nil
	}
	defer store.Close()
	service, err := inventory.NewService(store, info.UserID, organizations.Role(org.Role))
	if err != nil {
		return nil, failed("temporarily_unavailable", "Inventory access could not be initialized.", true), nil
	}
	page, err := service.SearchRecords(ctx, inventory.InventoryQuery{
		Search: input.Search, BookID: input.BookID, Status: input.Status,
		PossessionStatus: input.PossessionStatus, LocationID: input.LocationID,
		Page: input.Page, PageSize: input.PageSize,
	})
	if err != nil {
		return nil, mapDomainError(err), nil
	}
	records := make([]recordDTO, 0, len(page.Records))
	for _, record := range page.Records {
		records = append(records, toRecordDTO(record))
	}
	return nil, toolEnvelope{OK: true, Data: map[string]any{
		"records": records, "page": page.Page, "page_size": page.PageSize,
		"total_items": page.TotalItems, "total_pages": page.TotalPages,
	}}, nil
}

func (s *Server) inventoryRecord(ctx context.Context, req *mcp.CallToolRequest, input recordInput) (*mcp.CallToolResult, toolEnvelope, error) {
	if err := rejectUnknown(req, "organization_id", "record_id"); err != nil {
		return nil, toolEnvelope{}, err
	}
	info, org, err := s.resolveOrganization(ctx, input.OrganizationID, "inventory:read")
	if err != nil {
		return nil, failedFor(err), nil
	}
	if organizations.Role(org.Role) == organizations.RoleInspector {
		return nil, denied("forbidden", "Inspectors must use the active-grant lookup tool.", false), nil
	}
	store, err := s.dependencies.Tenants.OpenTenant(ctx, org.ID)
	if err != nil {
		return nil, failed("temporarily_unavailable", "The collection is temporarily unavailable.", true), nil
	}
	defer store.Close()
	service, err := inventory.NewService(store, info.UserID, organizations.Role(org.Role))
	if err != nil {
		return nil, failed("temporarily_unavailable", "Inventory access could not be initialized.", true), nil
	}
	record, err := service.RecordByID(ctx, input.RecordID)
	if err != nil {
		return nil, mapDomainError(err), nil
	}
	return nil, toolEnvelope{OK: true, Data: toRecordDTO(record)}, nil
}

func (s *Server) inventoryHistory(ctx context.Context, req *mcp.CallToolRequest, input recordHistoryInput) (*mcp.CallToolResult, toolEnvelope, error) {
	if err := rejectUnknown(req, "organization_id", "record_id", "page", "page_size"); err != nil {
		return nil, toolEnvelope{}, err
	}
	info, org, err := s.resolveOrganization(ctx, input.OrganizationID, "history:read")
	if err != nil {
		return nil, failedFor(err), nil
	}
	if !entitlements.ForPlan(org.Plan).CanViewAuditHistory {
		return nil, denied("plan_required", "Audit history is not included in the current collection plan.", false), nil
	}
	if organizations.Role(org.Role) == organizations.RoleInspector {
		return nil, denied("forbidden", "Inspector grants do not include record history.", false), nil
	}
	store, err := s.dependencies.Tenants.OpenTenant(ctx, org.ID)
	if err != nil {
		return nil, failed("temporarily_unavailable", "The collection is temporarily unavailable.", true), nil
	}
	defer store.Close()
	service, err := inventory.NewService(store, info.UserID, organizations.Role(org.Role))
	if err != nil {
		return nil, failed("temporarily_unavailable", "Inventory access could not be initialized.", true), nil
	}
	history, err := service.RecordHistoryPage(ctx, input.RecordID, input.Page, input.PageSize)
	if err != nil {
		return nil, mapDomainError(err), nil
	}
	versions := make([]recordDTO, 0, len(history.Records))
	for _, version := range history.Records {
		dto := toRecordDTO(version.Record)
		dto.SupersedesVersion = version.SupersedesVersion
		dto.CreatedByUserID = version.CreatedByUserID
		versions = append(versions, dto)
	}
	return nil, toolEnvelope{OK: true, Data: map[string]any{
		"versions": versions, "page": history.Page, "page_size": history.PageSize,
		"total_items": history.TotalItems, "total_pages": history.TotalPages,
	}}, nil
}

func (s *Server) dashboardStats(ctx context.Context, req *mcp.CallToolRequest, input organizationInput) (*mcp.CallToolResult, toolEnvelope, error) {
	if err := rejectUnknown(req, "organization_id"); err != nil {
		return nil, toolEnvelope{}, err
	}
	info, org, err := s.resolveOrganization(ctx, input.OrganizationID, "inventory:read")
	if err != nil {
		return nil, failedFor(err), nil
	}
	store, err := s.dependencies.Tenants.OpenTenant(ctx, org.ID)
	if err != nil {
		return nil, failed("temporarily_unavailable", "The collection is temporarily unavailable.", true), nil
	}
	defer store.Close()
	if organizations.Role(org.Role) == organizations.RoleInspector {
		return nil, denied("forbidden", "Dashboard statistics are not included in inspector grants.", false), nil
	}
	service, err := inventory.NewService(store, info.UserID, organizations.Role(org.Role))
	if err != nil {
		return nil, failed("temporarily_unavailable", "Inventory access could not be initialized.", true), nil
	}
	stats, err := service.DashboardStats(ctx)
	if err != nil {
		return nil, mapDomainError(err), nil
	}
	dto := dashboardStatsDTO{
		OnHand: stats.OnHand, ReceivedToday: stats.ReceivedToday, ReceivedWeek: stats.ReceivedWeek,
		DisposedToday: stats.DisposedToday, DisposedWeek: stats.DisposedWeek,
		NeedsReview: stats.NeedsReview,
	}
	if organizations.Role(org.Role).CanViewLocations() {
		dto.UnknownLocation = &stats.UnknownLocation
		dto.AwayFromStorage = &stats.AwayFromStorage
		dto.Missing = &stats.Missing
	}
	return nil, toolEnvelope{OK: true, Data: dto}, nil
}

func (s *Server) managedValues(ctx context.Context, req *mcp.CallToolRequest, input managedValuesInput) (*mcp.CallToolResult, toolEnvelope, error) {
	if err := rejectUnknown(req, "organization_id", "page", "page_size"); err != nil {
		return nil, toolEnvelope{}, err
	}
	info, org, err := s.resolveOrganization(ctx, input.OrganizationID, "inventory:read")
	if err != nil {
		return nil, failedFor(err), nil
	}
	if organizations.Role(org.Role) == organizations.RoleInspector {
		return nil, denied("forbidden", "Managed collection values are not included in inspector grants.", false), nil
	}
	store, err := s.dependencies.Tenants.OpenTenant(ctx, org.ID)
	if err != nil {
		return nil, failed("temporarily_unavailable", "The collection is temporarily unavailable.", true), nil
	}
	defer store.Close()
	service, err := inventory.NewService(store, info.UserID, organizations.Role(org.Role))
	if err != nil {
		return nil, failed("temporarily_unavailable", "Inventory access could not be initialized.", true), nil
	}
	values, err := service.ListManagedValuesPage(ctx, input.Page, input.PageSize)
	if err != nil {
		return nil, mapDomainError(err), nil
	}
	valueDTOs := make([]managedValueDTO, 0, len(values.Values))
	for _, value := range values.Values {
		valueDTOs = append(valueDTOs, managedValueDTO{Kind: value.Kind, Value: value.Value})
	}
	return nil, toolEnvelope{OK: true, Data: managedValuesDTO{
		Values: valueDTOs, Page: values.Page, PageSize: values.PageSize,
		TotalItems: values.TotalItems, TotalPages: values.TotalPages,
	}}, nil
}

func (s *Server) inspectorLookup(ctx context.Context, req *mcp.CallToolRequest, input inspectorLookupInput) (*mcp.CallToolResult, toolEnvelope, error) {
	if err := rejectUnknown(req, "organization_id", "barcode_or_serial"); err != nil {
		return nil, toolEnvelope{}, err
	}
	info, org, err := s.resolveOrganization(ctx, input.OrganizationID, "inventory:read")
	if err != nil {
		return nil, failedFor(err), nil
	}
	if organizations.Role(org.Role) != organizations.RoleInspector {
		return nil, denied("forbidden", "This tool is restricted to inspector-role memberships.", false), nil
	}
	store, err := s.dependencies.Tenants.OpenTenant(ctx, org.ID)
	if err != nil {
		return nil, failed("temporarily_unavailable", "The collection is temporarily unavailable.", true), nil
	}
	defer store.Close()
	service, err := reports.NewService(store, info.UserID, organizations.RoleInspector)
	if err != nil {
		return nil, failed("temporarily_unavailable", "Inspection access could not be initialized.", true), nil
	}
	record, err := service.FindInspectorRecord(ctx, input.BarcodeOrSerial)
	if err != nil {
		return nil, mapDomainError(err), nil
	}
	return nil, toolEnvelope{OK: true, Data: inspectorRecordDTO{
		ID: record.ID, BookID: record.BookID, BookName: record.BookName,
		RecordNumber: record.RecordNumber, Status: record.Status,
		SerialNumber: record.SerialNumber, Manufacturer: record.Manufacturer,
		Model: record.Model, Caliber: record.Caliber, FirearmType: record.FirearmType,
		AcquisitionDate: record.AcquisitionDate, DispositionDate: record.DispositionDate,
	}}, nil
}

func (s *Server) resolveOrganization(ctx context.Context, organizationID, requiredScope string) (*auth.TokenInfo, organizations.Organization, error) {
	info, err := s.tokenInfo(ctx)
	if err != nil {
		return nil, organizations.Organization{}, err
	}
	if !hasScope(info, requiredScope) {
		return nil, organizations.Organization{}, errMissingScope
	}
	parsed, err := uuid.Parse(organizationID)
	if err != nil || parsed.String() != organizationID || !slices.Contains(organizationIDs(info), organizationID) {
		return nil, organizations.Organization{}, organizations.ErrForbidden
	}
	if s.organizationBudgets != nil && !s.organizationBudgets.Allow(info.UserID+":"+organizationID) {
		return nil, organizations.Organization{}, errRateLimited
	}
	org, err := s.dependencies.Organizations.ForUser(ctx, info.UserID, organizationID)
	if err != nil {
		return nil, organizations.Organization{}, err
	}
	return info, org, nil
}

func (s *Server) liveOrganization(ctx context.Context, userID string, allowed []string, organizationID string) (organizations.Organization, error) {
	if !slices.Contains(allowed, organizationID) {
		return organizations.Organization{}, organizations.ErrForbidden
	}
	return s.dependencies.Organizations.ForUser(ctx, userID, organizationID)
}

func (s *Server) tokenInfo(ctx context.Context) (*auth.TokenInfo, error) {
	info := auth.TokenInfoFromContext(ctx)
	if info == nil || info.UserID == "" {
		return nil, errors.New("authenticated delegated access is required")
	}
	return info, nil
}

func boolPointer(value bool) *bool { return &value }

func hasScope(info *auth.TokenInfo, scope string) bool {
	return slices.Contains(info.Scopes, scope)
}

func organizationIDs(info *auth.TokenInfo) []string {
	if info == nil || info.Extra == nil {
		return nil
	}
	ids, _ := info.Extra["organization_ids"].([]string)
	return ids
}

func toOrganizationDTO(org organizations.Organization) organizationDTO {
	return organizationDTO{
		ID: org.ID, Name: org.Label(), Role: org.Role, Plan: string(org.Plan),
		PlanStatus: org.PlanStatus, TimeZone: org.TimeZone,
	}
}

func toRecordDTO(record inventory.Record) recordDTO {
	return recordDTO{
		ID: record.ID, BookID: record.BookID, BookName: record.BookName,
		RecordNumber: record.RecordNumber, Status: record.Status, Version: record.Version,
		ChangeKind: record.ChangeKind, ChangeReason: record.ChangeReason,
		SerialNumber: record.SerialNumber, Manufacturer: record.Manufacturer,
		Importer: record.Importer, Model: record.Model, Caliber: record.Caliber,
		FirearmType: record.FirearmType, AcquisitionDate: record.AcquisitionDate,
		AcquisitionContactID: record.AcquisitionContactID,
		AcquisitionContact:   record.AcquisitionContactName,
		PurchasePriceCents:   record.PurchasePriceCents,
		DispositionDate:      record.DispositionDate,
		DispositionContactID: record.DispositionContactID,
		DispositionContact:   record.DispositionContactName,
		SalePriceCents:       record.SalePriceCents,
		PossessionStatus:     string(record.PossessionStatus),
		LocationID:           record.CurrentLocationID, LocationName: record.CurrentLocationName,
		CustodianID: record.CurrentCustodianID, CustodianName: record.CurrentCustodianName,
		PossessionVersion: record.PossessionVersion, CreatedAt: record.CreatedAt,
	}
}

var errMissingScope = errors.New("required delegated scope is missing")
var errRateLimited = errors.New("operation rate limit exceeded")

func rejectUnknown(req *mcp.CallToolRequest, allowed ...string) error {
	if req == nil || req.Params == nil {
		return errors.New("invalid tool arguments")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(req.Params.Arguments, &fields); err != nil {
		return errors.New("invalid tool arguments")
	}
	for field := range fields {
		if !slices.Contains(allowed, field) {
			return fmt.Errorf("unknown argument %q", field)
		}
	}
	return nil
}

func denied(code, message string, retryable bool) toolEnvelope {
	id := uuid.NewString()
	slog.Warn("MCP operation denied", "request_id", id, "code", code, "retryable", retryable)
	return toolEnvelope{OK: false, Error: &toolError{Code: code, Message: message, Retryable: retryable, RequestID: id}}
}

func failed(code, message string, retryable bool) toolEnvelope {
	return denied(code, message, retryable)
}

func failedFor(err error) toolEnvelope {
	if errors.Is(err, errRateLimited) {
		return failed("rate_limited", "Too many operations for this collection. Retry in one minute.", true)
	}
	if errors.Is(err, errMissingScope) {
		return denied("forbidden", "The delegated grant does not include this operation.", false)
	}
	if !errors.Is(err, organizations.ErrForbidden) {
		slog.Error("MCP membership resolution failed", "error_type", fmt.Sprintf("%T", err))
		return failed("temporarily_unavailable", "Current authorization could not be resolved.", true)
	}
	return denied("not_found", "The requested organization is not available in this delegated grant.", false)
}

func mapDomainError(err error) toolEnvelope {
	switch {
	case errors.Is(err, errMissingScope):
		return denied("forbidden", "The delegated grant does not include this operation.", false)
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, sql.ErrConnDone):
		return failed("temporarily_unavailable", "The operation timed out or its database connection was unavailable.", true)
	case errors.Is(err, context.Canceled):
		return failed("canceled", "The operation was canceled. Check status before retrying.", true)
	case errors.Is(err, sql.ErrNoRows), errors.Is(err, reports.ErrReportNotFound),
		errors.Is(err, documents.ErrNotFound), errors.Is(err, forms4473.ErrNotFound),
		errors.Is(err, inventory.ErrLocationNotFound), errors.Is(err, inventory.ErrContactNotFound):
		return denied("not_found", "The resource is unavailable in this collection.", false)
	case errors.Is(err, reports.ErrPlanUnavailable), errors.Is(err, organizations.ErrPlanUnavailable),
		errors.Is(err, documents.ErrPlanUnavailable):
		return denied("plan_required", "The current collection plan does not include this operation.", false)
	case errors.Is(err, documents.ErrStorageLimit), errors.Is(err, inventory.ErrLifetimeLimit):
		return denied("quota_exceeded", "The collection owner has reached their plan allowance across all of their collections.", false)
	case errors.Is(err, inventory.ErrInventoryConflict), errors.Is(err, inventory.ErrDuplicate),
		errors.Is(err, reports.ErrAuditClosed), errors.Is(err, forms4473.ErrInvalidState),
		errors.Is(err, organizations.ErrInvitationExists):
		return denied("conflict", "The resource changed or already exists. Reload before retrying.", false)
	case errors.Is(err, documents.ErrIntegrity), errors.Is(err, forms4473.ErrIntegrity):
		return failed("integrity_failed", "The stored resource failed integrity verification.", false)
	case errors.Is(err, organizations.ErrForbidden):
		return denied("not_found", "The requested resource is not available in this organization.", false)
	case errors.Is(err, inventory.ErrForbidden), errors.Is(err, documents.ErrForbidden), errors.Is(err, forms4473.ErrForbidden):
		return denied("forbidden", "The current organization role does not permit this operation.", false)
	case errors.Is(err, inventory.ErrRecordNotFound):
		return denied("not_found", "The requested record is not available in this organization.", false)
	case errors.Is(err, reports.ErrForbidden):
		return denied("forbidden", "The current inspection grant does not permit this operation.", false)
	case errors.Is(err, reports.ErrAuditItemNotFound), errors.Is(err, reports.ErrAuditNotFound),
		errors.Is(err, reports.ErrGrantNotFound), errors.Is(err, reports.ErrNoActiveGrant):
		return denied("not_found", "The requested resource is not available in this organization.", false)
	default:
		var databaseError *mysql.MySQLError
		var networkError net.Error
		if errors.As(err, &databaseError) || errors.As(err, &networkError) {
			slog.Error("MCP infrastructure operation failed", "error_type", fmt.Sprintf("%T", err))
			return failed("temporarily_unavailable", "The operation is temporarily unavailable.", true)
		}
		return denied("validation_failed", "The request could not be completed with the supplied values.", false)
	}
}
