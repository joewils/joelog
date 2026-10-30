package mcpserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strconv"
	"time"

	"github.com/joewils/joeffl/internal/auditlog"
	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
	"github.com/joewils/joeffl/internal/reports"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type reportReadInput struct {
	OrganizationID string `json:"organization_id"`
	ReportID       string `json:"report_id"`
	Offset         int    `json:"offset,omitempty"`
	Length         int    `json:"length,omitempty"`
}

func (s *Server) registerReportTools(server *mcp.Server) {
	mcp.AddTool(server, &mcp.Tool{Name: "report_status", Description: "Get the durable status of a report job.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPointer(false)}}, wrapEnvelope(s.reportStatus))
	mcp.AddTool(server, &mcp.Tool{Name: "report_download", Description: "Get an authenticated report URL and integrity metadata, or a bounded base64 chunk for clients without HTTP artifact support. Chunk sizes are at most 256 KiB.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPointer(false)}}, wrapEnvelope(s.reportDownload))
	if s.dependencies.MutationsEnabled {
		mcp.AddTool(server, &mcp.Tool{Name: "report_generate", Description: "Generate a queued report, retry a failed report, or recover an abandoned running job after ten minutes. Completed artifacts are returned unchanged.",
			Annotations: &mcp.ToolAnnotations{OpenWorldHint: boolPointer(false), IdempotentHint: true}}, wrapEnvelope(s.reportGenerate))
		s.registerReportMutations(server)
	}
}

func (s *Server) withReport(ctx context.Context, organizationID, scope string, work func(*reports.Service, *platformdb.TenantStore) toolEnvelope) toolEnvelope {
	info, org, err := s.resolveOrganization(ctx, organizationID, scope)
	if err != nil {
		return failedFor(err)
	}
	store, err := s.dependencies.Tenants.OpenTenant(ctx, org.ID)
	if err != nil {
		return failed("temporarily_unavailable", "The collection is unavailable.", true)
	}
	defer store.Close()
	service, err := reports.NewService(store, info.UserID, organizations.Role(org.Role))
	if err != nil {
		return classifyDomainError(err)
	}
	return work(service, store)
}

func (s *Server) reportStatus(ctx context.Context, req *mcp.CallToolRequest, input reportReadInput) (*mcp.CallToolResult, toolEnvelope, error) {
	if err := rejectUnknown(req, "organization_id", "report_id"); err != nil {
		return nil, toolEnvelope{}, err
	}
	result := s.withReport(ctx, input.OrganizationID, "reports:read", func(service *reports.Service, _ *platformdb.TenantStore) toolEnvelope {
		run, err := service.ReportStatus(ctx, input.ReportID)
		if err != nil {
			return classifyDomainError(err)
		}
		return toolEnvelope{OK: true, Data: reportDTO(run)}
	})
	return nil, result, nil
}

func (s *Server) reportGenerate(ctx context.Context, req *mcp.CallToolRequest, input reportReadInput) (*mcp.CallToolResult, toolEnvelope, error) {
	if err := rejectUnknown(req, "organization_id", "report_id"); err != nil {
		return nil, toolEnvelope{}, err
	}
	result := s.withReport(ctx, input.OrganizationID, "reports:write", func(service *reports.Service, _ *platformdb.TenantStore) toolEnvelope {
		info, err := s.tokenInfo(ctx)
		if err != nil {
			return failedFor(err)
		}
		clientID, _ := info.Extra["client_id"].(string)
		ctx = auditlog.WithDelegation(ctx, auditlog.Delegation{ClientID: clientID, GrantID: artifactGrant(info), RequestID: input.ReportID})
		if s.reportBudgets != nil && !s.reportBudgets.Allow(info.UserID+":"+input.OrganizationID) {
			return failed("rate_limited", "Report generation is limited to ten attempts per minute per user and collection.", true)
		}
		run, err := service.ReportStatus(ctx, input.ReportID)
		if err != nil {
			return classifyDomainError(err)
		}
		if run.Status != "completed" {
			if err := service.RetryReport(ctx, run.ID); err != nil {
				if errors.Is(err, reports.ErrReportRunning) {
					return denied("conflict", "Report is already running or cannot yet be recovered. Check its status before retrying.", true)
				}
				return classifyDomainError(err)
			}
			artifact, err := service.ProcessReport(ctx, run.ID)
			if err != nil {
				s.dependencies.Logger.Error("MCP report generation failed", "organization_id", input.OrganizationID, "report_id", run.ID)
				return failed("temporarily_unavailable", "Report generation failed. The durable job may be retried.", true)
			}
			run = artifact.ReportRun
		}
		return toolEnvelope{OK: true, Data: reportDTO(run)}
	})
	return nil, result, nil
}

func (s *Server) reportDownload(ctx context.Context, req *mcp.CallToolRequest, input reportReadInput) (*mcp.CallToolResult, toolEnvelope, error) {
	if err := rejectUnknown(req, "organization_id", "report_id", "offset", "length"); err != nil {
		return nil, toolEnvelope{}, err
	}
	if input.Offset < 0 || input.Length < 0 || input.Length > 256<<10 {
		return nil, denied("validation_failed", "Offset must be nonnegative and length at most 262144 bytes.", false), nil
	}
	result := s.withReport(ctx, input.OrganizationID, "reports:read", func(service *reports.Service, _ *platformdb.TenantStore) toolEnvelope {
		artifact, err := service.ReportArtifactByID(ctx, input.ReportID)
		if err != nil {
			return classifyDomainError(err)
		}
		if !validReportDigest(artifact) {
			return failed("integrity_failed", "The stored report failed integrity verification.", false)
		}
		data := reportDTO(artifact.ReportRun)
		data["content_type"], data["byte_size"] = artifact.ContentType, len(artifact.Content)
		data["sha256"] = hex.EncodeToString(artifact.SHA256)
		data["download_url"] = s.dependencies.OAuth.Issuer() + "/mcp/reports/" + input.OrganizationID + "/" + input.ReportID
		if input.Length > 0 {
			if input.Offset > len(artifact.Content) {
				return denied("validation_failed", "Offset is beyond the artifact.", false)
			}
			end := min(len(artifact.Content), input.Offset+input.Length)
			data["base64"], data["offset"], data["next_offset"] = base64.StdEncoding.EncodeToString(artifact.Content[input.Offset:end]), input.Offset, end
			data["eof"] = end == len(artifact.Content)
		}
		return toolEnvelope{OK: true, Data: data}
	})
	return nil, result, nil
}

func validReportDigest(artifact reports.ReportArtifact) bool {
	digest := sha256.Sum256(artifact.Content)
	return len(artifact.SHA256) == len(digest) && hex.EncodeToString(artifact.SHA256) == hex.EncodeToString(digest[:])
}

func (s *Server) registerReportRoutes(mux *http.ServeMux, bearer func(http.Handler) http.Handler) {
	mux.Handle("GET /mcp/reports/{organizationID}/{reportID}", bearer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		input := reportReadInput{OrganizationID: r.PathValue("organizationID"), ReportID: r.PathValue("reportID")}
		result := s.withReport(r.Context(), input.OrganizationID, "reports:read", func(service *reports.Service, _ *platformdb.TenantStore) toolEnvelope {
			artifact, err := service.ReportArtifactByID(r.Context(), input.ReportID)
			if err != nil {
				return classifyDomainError(err)
			}
			if !validReportDigest(artifact) {
				return failed("integrity_failed", "The stored report failed integrity verification.", false)
			}
			w.Header().Set("Content-Type", artifact.ContentType)
			w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": artifact.Filename}))
			w.Header().Set("Content-Length", strconv.Itoa(len(artifact.Content)))
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Digest", "sha-256="+base64.StdEncoding.EncodeToString(artifact.SHA256))
			if _, err := w.Write(artifact.Content); err != nil {
				s.dependencies.Logger.Warn("MCP report download interrupted", "report_id", input.ReportID)
			}
			return toolEnvelope{OK: true}
		})
		if !result.OK {
			status := http.StatusForbidden
			if result.Error.Code == "not_found" {
				status = http.StatusNotFound
			} else if result.Error.Retryable {
				status = http.StatusServiceUnavailable
			}
			http.Error(w, result.Error.Message, status)
		}
	})))
}

type reportActionInput struct {
	BookID          string   `json:"book_id,omitempty"`
	Kind            string   `json:"kind,omitempty"`
	Format          string   `json:"format,omitempty"`
	IncludeLocation bool     `json:"include_location,omitempty"`
	AuditID         string   `json:"audit_id,omitempty"`
	Name            string   `json:"name,omitempty"`
	FirearmID       string   `json:"firearm_id,omitempty"`
	Note            string   `json:"note,omitempty"`
	InspectorUserID string   `json:"inspector_user_id,omitempty"`
	BookIDs         []string `json:"book_ids,omitempty"`
	ExpiresAt       string   `json:"expires_at,omitempty"`
	GrantID         string   `json:"grant_id,omitempty"`
}

func reportMutationOperation(ctx context.Context, service *reports.Service, operation string, input reportActionInput) (any, error) {
	switch operation {
	case "report_request":
		var run reports.ReportRun
		var err error
		switch input.Kind {
		case "bound_book":
			run, err = service.RequestBoundBookReport(ctx, input.BookID, input.Format)
		case "collection_inventory":
			run, err = service.RequestCollectionInventoryReport(ctx, input.BookID, input.Format, input.IncludeLocation)
		case "barcode_labels":
			run, err = service.RequestBarcodeLabels(ctx, input.BookID)
		default:
			return nil, errors.New("report kind must be bound_book, collection_inventory, or barcode_labels")
		}

		return reportDTO(run), err
	case "audit_create":
		audit, err := service.CreateInventoryAudit(ctx, input.Name, input.BookID, platformdb.Page{Number: 1, Size: 1})
		return auditDTO(audit.InventoryAudit), err
	case "audit_complete":
		audit, err := service.CompleteInventoryAudit(ctx, input.AuditID, platformdb.Page{Number: 1, Size: 1})
		return auditDTO(audit.InventoryAudit), err
	case "audit_item_found":
		return map[string]string{"audit_id": input.AuditID, "firearm_id": input.FirearmID}, service.MarkAuditItemFound(ctx, input.AuditID, input.FirearmID)
	case "audit_item_not_located":
		return map[string]string{"audit_id": input.AuditID, "firearm_id": input.FirearmID}, service.MarkAuditItemNotLocated(ctx, input.AuditID, input.FirearmID, input.Note)
	case "audit_item_reset":
		return map[string]string{"audit_id": input.AuditID, "firearm_id": input.FirearmID}, service.ResetAuditItem(ctx, input.AuditID, input.FirearmID)
	case "inspector_grant_create":
		at, err := time.Parse(time.RFC3339, input.ExpiresAt)
		if err != nil {
			return nil, fmt.Errorf("invalid grant expiry: %w", err)
		}
		grant, err := service.CreateInspectorGrant(ctx, reports.InspectorGrantInput{
			InspectorUserID: input.InspectorUserID, BookIDs: input.BookIDs, ExpiresAt: at,
		})
		return inspectorGrantDTO(grant), err
	case "inspector_grant_revoke":
		return map[string]string{"grant_id": input.GrantID}, service.RevokeInspectorGrant(ctx, input.GrantID)
	default:
		return nil, errors.New("unknown report operation")
	}
}

func (s *Server) registerReportMutations(server *mcp.Server) {
	for _, spec := range []struct {
		name, scope, description string
		consequential            bool
	}{
		{"report_request", "reports:write", "Queue a durable bound-book export, collection report, or barcode label job. Generate it with report_generate.", false},
		{"audit_create", "audits:write", "Create a physical inventory audit from an immutable snapshot of on-hand records.", false},
		{"audit_complete", "audits:write", "Complete and permanently freeze an inventory audit. Requires exact-input confirmation.", true},
		{"audit_item_found", "audits:write", "Mark an open audit item found by firearm ID or barcode.", false},
		{"audit_item_not_located", "audits:write", "Mark an open audit item not located with an optional note.", false},
		{"audit_item_reset", "audits:write", "Reset an open audit item to pending.", false},
		{"inspector_grant_create", "inspectors:manage", "Grant an inspector selected bound books for up to 30 days. Requires confirmation.", true},
		{"inspector_grant_revoke", "inspectors:manage", "Immediately revoke an inspector's book grant. Requires confirmation.", true},
	} {
		name, scope, consequential := spec.name, spec.scope, spec.consequential
		mcp.AddTool(server, &mcp.Tool{Name: name, Description: spec.description,
			Annotations: &mcp.ToolAnnotations{OpenWorldHint: boolPointer(false), IdempotentHint: true,
				DestructiveHint: boolPointer(consequential)}},
			wrapEnvelope(func(ctx context.Context, req *mcp.CallToolRequest, input mutationInput[reportActionInput]) (*mcp.CallToolResult, toolEnvelope, error) {
				if req == nil || req.Params == nil {
					return nil, toolEnvelope{}, errors.New("invalid mutation request")
				}
				decoder := json.NewDecoder(bytes.NewReader(req.Params.Arguments))
				decoder.DisallowUnknownFields()
				if err := decoder.Decode(&input); err != nil {
					return nil, toolEnvelope{}, err
				}
				result := s.mutate(ctx, input.OrganizationID, scope, name, input.Input, input.IdempotencyKey,
					input.Confirmation, consequential, func(txCtx context.Context, inventoryService *inventory.Service) (any, error) {
						info, err := s.tokenInfo(txCtx)
						if err != nil {
							return nil, err
						}
						store, err := s.dependencies.Tenants.OpenTenant(txCtx, input.OrganizationID)
						if err != nil {
							return nil, err
						}
						defer store.Close()
						service, err := reports.NewService(store, info.UserID, inventoryService.ActorRole())
						if err != nil {
							return nil, err
						}
						return reportMutationOperation(txCtx, service, name, input.Input)
					})
				return nil, result, nil
			}))
	}
}
