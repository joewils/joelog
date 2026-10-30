package mcpserver

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/joewils/joeffl/internal/entitlements"
	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
	"github.com/joewils/joeffl/internal/reports"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type collectionReadInput struct {
	OrganizationID  string `json:"organization_id"`
	RecordID        string `json:"record_id,omitempty"`
	AuditID         string `json:"audit_id,omitempty"`
	IncludeInactive bool   `json:"include_inactive,omitempty"`
	Page            int    `json:"page,omitempty"`
	PageSize        int    `json:"page_size,omitempty"`
}

func inputPage(number, size int) (platformdb.Page, error) {
	if number == 0 {
		number = 1
	}
	if size == 0 {
		size = 25
	}
	page := platformdb.Page{Number: number, Size: size}
	return page, page.Validate()
}

func (s *Server) registerCollectionTools(server *mcp.Server) {
	for _, spec := range []struct{ name, scope, description string }{
		{"licenses_list", "inventory:read", "Page through collection license profiles. Books are listed separately."},
		{"books_list", "inventory:read", "Page through collection bound books."},
		{"contacts_list", "inventory:read", "Page through collection contacts."},
		{"locations_list", "locations:read", "Page through storage locations with role-aware address redaction."},
		{"possession_state", "locations:read", "Read a firearm's current possession state."},
		{"possession_history", "locations:read", "Page through a firearm's role-redacted possession events."},
		{"audits_list", "audits:read", "Page through physical inventory audits."},
		{"audit_detail", "audits:read", "Read an audit summary and one page of snapshot items."},
		{"reports_list", "reports:read", "Page through report runs and their durable generation status."},
		{"inspector_grants_list", "inspectors:manage", "Page through scoped inspector grants."},
		{"inspector_inventory", "inventory:read", "Page through inventory covered by the inspector's active book grants."},
		{"audit_events", "history:read", "Page through collection audit metadata; requires audit-history entitlement."},
	} {
		name, scope := spec.name, spec.scope
		mcp.AddTool(server, &mcp.Tool{Name: name, Description: spec.description,
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPointer(false)}},
			wrapEnvelope(func(ctx context.Context, req *mcp.CallToolRequest, input collectionReadInput) (*mcp.CallToolResult, toolEnvelope, error) {
				if err := rejectUnknown(req, "organization_id", "record_id", "audit_id", "include_inactive", "page", "page_size"); err != nil {
					return nil, toolEnvelope{}, err
				}
				result := s.readCollection(ctx, input, name, scope)
				return envelopeResult(result), result, nil
			}))
	}
}

func envelopeResult(result toolEnvelope) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: !result.OK}
}

func wrapEnvelope[T any](handler func(context.Context, *mcp.CallToolRequest, T) (*mcp.CallToolResult, toolEnvelope, error)) func(context.Context, *mcp.CallToolRequest, T) (*mcp.CallToolResult, toolEnvelope, error) {
	return func(ctx context.Context, req *mcp.CallToolRequest, input T) (*mcp.CallToolResult, toolEnvelope, error) {
		result, envelope, err := handler(ctx, req, input)
		if err == nil {
			encoded, encodeErr := json.Marshal(envelope)
			if encodeErr != nil || len(encoded) > 4<<20 {
				envelope = failed("result_too_large", "The result exceeds the response budget. Request a smaller page or use an artifact download.", false)
				result = nil
			}
		}
		if err == nil && !envelope.OK {
			if result == nil {
				result = &mcp.CallToolResult{}
			}
			result.IsError = true
		}
		return result, envelope, err
	}
}

func pagedData(items any, page platformdb.Page, count int) toolEnvelope {
	return toolEnvelope{OK: true, Data: map[string]any{
		"items": items, "page": page.Number, "page_size": page.Size,
		"next_page": func() any {
			if count == page.Size {
				return page.Number + 1
			}
			return nil
		}(),
	}}
}

func (s *Server) readCollection(ctx context.Context, input collectionReadInput, operation, scope string) toolEnvelope {
	page, err := inputPage(input.Page, input.PageSize)
	if err != nil {
		return mapDomainError(err)
	}
	info, org, err := s.resolveOrganization(ctx, input.OrganizationID, scope)
	if err != nil {
		return failedFor(err)
	}
	store, err := s.dependencies.Tenants.OpenTenant(ctx, org.ID)
	if err != nil {
		return failed("temporarily_unavailable", "The collection is unavailable.", true)
	}
	defer store.Close()
	role := organizations.Role(org.Role)
	if role == organizations.RoleInspector && operation != "inspector_inventory" {
		return denied("forbidden", "Inspectors must use grant-scoped inspection tools.", false)
	}
	if operation == "audit_events" {
		if !entitlements.ForPlan(org.Plan).CanViewAuditHistory {
			return denied("plan_required", "Audit history requires Collector Plus.", false)
		}
		return s.auditEvents(ctx, store, page)
	}
	if operation == "inspector_inventory" || operation == "audits_list" || operation == "audit_detail" ||
		operation == "reports_list" || operation == "inspector_grants_list" {
		service, err := reports.NewService(store, info.UserID, role)
		if err != nil {
			return mapDomainError(err)
		}
		var rows []map[string]any
		switch operation {
		case "inspector_inventory":
			records, err := service.InspectorInventory(ctx, page)
			if err != nil {
				return mapDomainError(err)
			}
			for _, r := range records {
				rows = append(rows, map[string]any{"id": r.ID, "book_id": r.BookID, "book_name": r.BookName,
					"record_number": r.RecordNumber, "status": r.Status, "serial_number": r.SerialNumber,
					"manufacturer": r.Manufacturer, "model": r.Model, "caliber": r.Caliber,
					"firearm_type": r.FirearmType, "acquisition_date": r.AcquisitionDate, "disposition_date": r.DispositionDate})
			}
		case "audits_list":
			audits, err := service.ListInventoryAudits(ctx, page)
			if err != nil {
				return mapDomainError(err)
			}
			for _, a := range audits {
				rows = append(rows, auditDTO(a))
			}
		case "audit_detail":
			audit, err := service.InventoryAuditByID(ctx, input.AuditID, page)
			if err != nil {
				return mapDomainError(err)
			}
			for _, item := range audit.Items {
				rows = append(rows, map[string]any{"firearm_id": item.FirearmID, "expected_version": item.ExpectedVersion,
					"record_number": item.RecordNumber, "serial_number": item.SerialNumber,
					"manufacturer": item.Manufacturer, "model": item.Model, "result": item.Result, "note": item.Note,
					"checked_at": item.CheckedAt, "possession_status": item.ExpectedPossessionStatus,
					"location_path": item.ExpectedLocationPath})
			}
			data := auditDTO(audit.InventoryAudit)
			data["items"] = rows
			data["page"], data["page_size"] = page.Number, page.Size
			data["next_page"] = nil
			if len(rows) == page.Size {
				data["next_page"] = page.Number + 1
			}
			return toolEnvelope{OK: true, Data: data}
		case "reports_list":
			runs, err := service.ListReports(ctx, page)
			if err != nil {
				return mapDomainError(err)
			}
			for _, run := range runs {
				rows = append(rows, reportDTO(run))
			}
		case "inspector_grants_list":
			grants, err := service.ListInspectorGrants(ctx, page)
			if err != nil {
				return mapDomainError(err)
			}
			for _, grant := range grants {
				rows = append(rows, inspectorGrantDTO(grant))
			}
		}
		if rows == nil {
			rows = make([]map[string]any, 0)
		}
		return pagedData(rows, page, len(rows))
	}
	service, err := inventory.NewService(store, info.UserID, role)
	if err != nil {
		return mapDomainError(err)
	}
	rows := make([]map[string]any, 0)
	switch operation {
	case "licenses_list":
		licenses, err := service.LicensePage(ctx, page)
		if err != nil {
			return mapDomainError(err)
		}
		for _, license := range licenses {
			rows = append(rows, licenseDTO(license))
		}
	case "books_list":
		books, err := service.BookPage(ctx, page)
		if err != nil {
			return mapDomainError(err)
		}
		for _, book := range books {
			rows = append(rows, bookDTO(book))
		}
	case "contacts_list":
		contacts, err := service.ListContacts(ctx, page)
		if err != nil {
			return mapDomainError(err)
		}
		for _, contact := range contacts {
			rows = append(rows, contactDTO(contact))
		}
	case "locations_list":
		locations, err := service.LocationPage(ctx, input.IncludeInactive, page)
		if err != nil {
			return mapDomainError(err)
		}
		for _, location := range locations {
			rows = append(rows, locationDTO(location))
		}
	case "possession_state":
		state, err := service.CurrentPossession(ctx, input.RecordID)
		if err != nil {
			return mapDomainError(err)
		}
		return toolEnvelope{OK: true, Data: possessionDTO(state)}
	case "possession_history":
		events, err := service.PossessionHistory(ctx, input.RecordID, page)
		if err != nil {
			return mapDomainError(err)
		}
		for _, event := range events {
			rows = append(rows, map[string]any{"id": event.ID, "firearm_id": event.FirearmID, "type": event.EventType,
				"from_status": event.FromStatus, "to_status": event.ToStatus,
				"from_location_id": event.FromLocationID, "to_location_id": event.ToLocationID,
				"from_location_path": event.FromLocationPath, "to_location_path": event.ToLocationPath,
				"custodian_contact_id": event.CustodianContactID, "party_name": event.PartyName,
				"effective_at": event.EffectiveAt, "recorded_at": event.RecordedAt,
				"performed_by_user_id": event.PerformedByUserID, "notes": event.Notes, "corrects_event_id": event.CorrectsEventID})
		}
	default:
		return denied("validation_failed", "Unknown collection operation.", false)
	}
	return pagedData(rows, page, len(rows))
}

func licenseDTO(license inventory.License) map[string]any {
	return map[string]any{"id": license.ID, "name": license.DisplayName,
		"license_number": license.LicenseNumber, "license_type": license.LicenseType,
		"expiration_date": license.ExpirationDate, "premises_address": license.PremisesAddress,
		"city": license.City, "state_code": license.StateCode, "postal_code": license.PostalCode, "created_at": license.CreatedAt}
}

func bookDTO(book inventory.BoundBook) map[string]any {
	return map[string]any{"id": book.ID, "license_id": book.LicenseID,
		"name": book.DisplayName, "category": book.Category, "status": book.Status,
		"next_record_number": book.NextRecordNumber, "created_at": book.CreatedAt}
}

func contactDTO(contact inventory.Contact) map[string]any {
	return map[string]any{"id": contact.ID, "type": contact.ContactType, "name": contact.DisplayName,
		"ffl_number": contact.FFLNumber, "ffl_expiration_date": contact.FFLExpirationDate,
		"ffl_status": contact.FFLStatus, "address_line1": contact.AddressLine1,
		"address_line2": contact.AddressLine2, "city": contact.City, "state_code": contact.StateCode,
		"postal_code": contact.PostalCode, "country_code": contact.CountryCode, "created_at": contact.CreatedAt}
}

func locationDTO(location inventory.StorageLocation) map[string]any {
	return map[string]any{"id": location.ID, "parent_id": location.ParentID,
		"name": location.Name, "kind": location.Kind, "path": location.Path,
		"address_line1": location.AddressLine1, "address_line2": location.AddressLine2,
		"city": location.City, "state_code": location.StateCode, "postal_code": location.PostalCode,
		"country_code": location.CountryCode, "license_id": location.LicenseID, "contact_id": location.ContactID,
		"active": location.Active, "updated_at": location.UpdatedAt}
}

func possessionDTO(state inventory.PossessionState) map[string]any {
	return map[string]any{"firearm_id": state.FirearmID,
		"regulatory_status": state.RegulatoryStatus, "status": state.Status,
		"location_id": state.LocationID, "location_path": state.LocationPath,
		"custodian_contact_id": state.CustodianContactID, "custodian_name": state.CustodianName,
		"last_event_id": state.LastEventID, "effective_at": state.EffectiveAt,
		"version": state.Version, "updated_at": state.UpdatedAt}
}

func auditDTO(a reports.InventoryAudit) map[string]any {
	return map[string]any{"id": a.ID, "name": a.DisplayName, "book_id": a.BookID, "book_name": a.BookName,
		"status": a.Status, "pending_count": a.PendingCount, "found_count": a.FoundCount,
		"missing_count": a.MissingCount, "total_count": a.TotalCount, "created_at": a.CreatedAt, "completed_at": a.CompletedAt}
}

func reportDTO(r reports.ReportRun) map[string]any {
	return map[string]any{"id": r.ID, "kind": r.ReportKind, "format": r.Format, "format_version": r.FormatVersion,
		"book_id": r.BookID, "book_name": r.BookName, "status": r.Status,
		"requested_at": r.RequestedAt, "completed_at": r.CompletedAt, "row_count": r.RowCount, "filename": r.Filename}
}

func inspectorGrantDTO(g reports.InspectorGrant) map[string]any {
	return map[string]any{"id": g.ID, "inspector_user_id": g.InspectorUserID, "starts_at": g.StartsAt,
		"expires_at": g.ExpiresAt, "revoked_at": g.RevokedAt, "book_ids": g.BookIDs, "book_names": g.BookNames}
}

func (s *Server) auditEvents(ctx context.Context, store *platformdb.TenantStore, page platformdb.Page) toolEnvelope {
	info, err := s.tokenInfo(ctx)
	if err != nil {
		return failedFor(err)
	}
	_, org, err := s.resolveOrganization(ctx, store.OrganizationID(), "history:read")
	if err != nil {
		return failedFor(err)
	}
	service, err := reports.NewService(store, info.UserID, organizations.Role(org.Role))
	if err != nil {
		return classifyDomainError(err)
	}
	events, err := service.AuditMetadataPage(ctx, page)
	if err != nil {
		return classifyDomainError(err)
	}
	items := make([]map[string]any, 0)
	for _, event := range events {
		items = append(items, map[string]any{"id": event.ID, "actor_user_id": event.ActorUserID, "action": event.Action,
			"subject_type": event.SubjectType, "subject_id": event.SubjectID, "occurred_at": event.OccurredAt})
	}
	return pagedData(items, page, len(items))
}

// Keep domain failures distinguishable without exposing database error text.
func classifyDomainError(err error) toolEnvelope {
	switch {
	case errors.Is(err, sql.ErrNoRows), errors.Is(err, reports.ErrReportNotFound), errors.Is(err, inventory.ErrLocationNotFound):
		return denied("not_found", "The requested resource is unavailable.", false)
	case errors.Is(err, reports.ErrPlanUnavailable), errors.Is(err, organizations.ErrPlanUnavailable):
		return denied("plan_required", "The collection plan does not include this operation.", false)
	case errors.Is(err, inventory.ErrInventoryConflict), errors.Is(err, reports.ErrAuditClosed):
		return denied("conflict", "The resource changed; reload before retrying.", false)
	}
	return mapDomainError(err)
}
