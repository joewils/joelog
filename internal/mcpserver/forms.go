package mcpserver

import (
	"context"
	"database/sql"
	"errors"
	"net/url"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/forms4473"
	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const formsSensitiveScope = "forms:read"

type formFirearmInput struct {
	FirearmID     string `json:"firearm_id"`
	PrivatelyMade bool   `json:"privately_made,omitempty"`
}

type formNICSInput struct {
	Status                    string `json:"status"`
	TransactionNumber         string `json:"transaction_number,omitempty"`
	ContactedAt               string `json:"contacted_at,omitempty"`
	ResponseAt                string `json:"response_at,omitempty"`
	TransferAllowedAt         string `json:"transfer_allowed_at,omitempty"`
	AdditionalDelayReceivedAt string `json:"additional_delay_received_at,omitempty"`
	Under21NoResponse         bool   `json:"under_21_no_response,omitempty"`
	ExceptionReason           string `json:"exception_reason,omitempty"`
}

type formToolInput struct {
	OrganizationID    string              `json:"organization_id"`
	FormID            string              `json:"form_id,omitempty"`
	ExpectedVersion   int                 `json:"expected_version,omitempty"`
	DocumentID        string              `json:"document_id,omitempty"`
	TransactionNumber string              `json:"transaction_number,omitempty"`
	Responses         forms4473.Responses `json:"responses,omitempty"`
	Firearms          []formFirearmInput  `json:"firearms,omitempty"`
	NICS              formNICSInput       `json:"nics,omitempty"`
	Reason            string              `json:"reason,omitempty"`
	IdempotencyKey    string              `json:"idempotency_key,omitempty"`
	ConfirmationToken string              `json:"confirmation,omitempty"`
	Page              int                 `json:"page,omitempty"`
	PageSize          int                 `json:"page_size,omitempty"`
}

func (s *Server) registerFormTools(server *mcp.Server) {
	if !s.dependencies.FormsEnabled || len(s.dependencies.Form4473Key) != 32 {
		return
	}
	for _, spec := range []struct {
		name, description string
		write             bool
	}{
		{"forms4473_definition", "Read the explicitly unapproved draft Form 4473 definition; not a production compliance claim.", false},
		{"forms4473_list", "List bounded Form 4473 metadata under the sensitive-data scope.", false},
		{"forms4473_get", "Read sensitive encrypted-at-rest draft responses and paginated child collections.", false},
		{"forms4473_available_documents", "List bounded documents on this form's firearms that are available for linking.", false},
		{"forms4473_handoff", "Open the authenticated website for human certification, finalization or signed correction. Does not sign or finalize.", false},
		{"forms4473_create", "Create an unsigned Form 4473 draft using existing validation and encryption.", true},
		{"forms4473_save", "Save an unsigned draft; does not certify or finalize.", true},
		{"forms4473_record_nics", "Record a supplied NICS result; never contacts NICS or decides eligibility.", true},
		{"forms4473_link_document", "Link an existing private firearm document to a Form 4473.", true},
		{"forms4473_correct", "Request a human-controlled signed correction on the website; no agent signature is created.", false},
		{"forms4473_void", "Void a retained Form 4473. First prepare_confirmation for operation forms4473_void with input {organization_id,form_id,reason,expected_version}; pass the returned confirmation.", true},
	} {
		if spec.write && !s.dependencies.MutationsEnabled {
			continue
		}
		name := spec.name
		mcp.AddTool(server, &mcp.Tool{Name: name, Description: spec.description,
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: !spec.write, OpenWorldHint: boolPointer(false)}},
			wrapEnvelope(func(ctx context.Context, req *mcp.CallToolRequest, input formToolInput) (*mcp.CallToolResult, toolEnvelope, error) {
				if err := rejectUnknown(req, "organization_id", "form_id", "expected_version", "document_id", "transaction_number", "responses", "firearms", "nics", "reason", "idempotency_key", "confirmation", "page", "page_size"); err != nil {
					return nil, denied("invalid_arguments", "Unknown form argument; agent attestations are not accepted.", false), nil
				}
				return nil, s.formTool(ctx, name, input), nil
			}))
	}
}

func (s *Server) formService(ctx context.Context, orgID string, scopes ...string) (*forms4473.Service, error) {
	if !s.dependencies.FormsEnabled {
		return nil, forms4473.ErrForbidden
	}
	scope := formsSensitiveScope
	if len(scopes) != 0 {
		scope = scopes[0]
	}
	info, org, err := s.resolveOrganization(ctx, orgID, scope)
	if err != nil {
		return nil, err
	}
	if organizations.Role(org.Role) == organizations.RoleGuest || organizations.Role(org.Role) == organizations.RoleInspector {
		return nil, forms4473.ErrForbidden
	}
	store, err := s.dependencies.Tenants.OpenTenant(ctx, orgID)
	if err != nil {
		return nil, err
	}
	return forms4473.NewService(store, info.UserID, organizations.Role(org.Role), s.dependencies.Form4473Key)
}

func formFailure(err error) toolEnvelope {
	if errors.Is(err, forms4473.ErrInvalidState) || errors.Is(err, forms4473.ErrIncomplete) {
		return denied("invalid_state", "The form cannot perform this transition. Review the draft and complete required human steps on the website.", false)
	}
	return mapDomainError(err)
}

func (s *Server) formTool(ctx context.Context, op string, input formToolInput) toolEnvelope {
	scope := formsSensitiveScope
	switch op {
	case "forms4473_create", "forms4473_save", "forms4473_record_nics", "forms4473_link_document", "forms4473_void":
		scope = "forms:write"
	}
	service, err := s.formService(ctx, input.OrganizationID, scope)
	if err != nil {
		return formFailure(err)
	}
	paging, err := inputPage(input.Page, input.PageSize)
	if err != nil {
		return mapDomainError(err)
	}
	page, size := paging.Number, paging.Size
	switch op {
	case "forms4473_definition":
		d := forms4473.CurrentDefinition
		questions := make([]map[string]string, 0, len(d.Questions))
		for _, q := range d.Questions {
			questions = append(questions, map[string]string{"id": q.ID, "prompt": q.Prompt})
		}
		return toolEnvelope{OK: true, Data: map[string]any{"version": d.Version, "revision_date": d.RevisionDate, "approval_status": d.ApprovalStatus, "source_url": d.SourceURL, "eligibility_questions": questions, "human_attestation_required": true}}
	case "forms4473_list":
		records, err := service.List(ctx, paging)
		if err != nil {
			return formFailure(err)
		}
		items := make([]map[string]any, 0, len(records))
		for _, r := range records {
			items = append(items, formDTO(r, false))
		}
		return pagedData(items, paging, len(items))
	case "forms4473_get":
		record, err := service.Get(ctx, input.FormID, paging)
		if err != nil {
			return formFailure(err)
		}
		data := formDTO(record, true)
		data["children_page"], data["children_page_size"] = page, size
		if len(record.Firearms) == size || len(record.NICSChecks) == size || len(record.Documents) == size || len(record.Signatures) == size {
			data["children_next_page"] = page + 1
		}
		return toolEnvelope{OK: true, Data: data}
	case "forms4473_available_documents":
		documents, err := service.AvailableDocuments(ctx, input.FormID, paging)
		if err != nil {
			return formFailure(err)
		}
		items := make([]map[string]any, 0, len(documents))
		for _, d := range documents {
			items = append(items, formDocumentDTO(d))
		}
		return pagedData(items, paging, len(items))
	case "forms4473_handoff", "forms4473_correct":
		if _, err := uuid.Parse(input.FormID); err != nil {
			return formFailure(err)
		}
		if _, err := service.Get(ctx, input.FormID, platformdb.Page{Number: 1, Size: 1}); err != nil {
			return formFailure(err)
		}
		return toolEnvelope{OK: true, Data: map[string]any{"human_action_required": true,
			"url":               s.dependencies.OAuth.Issuer() + "/app/forms-4473/" + url.PathEscape(input.FormID),
			"message":           "Sign in on the website and select the consented collection. Certification, finalization and signed corrections require a human; no attestation has been made.",
			"definition_status": forms4473.CurrentDefinition.ApprovalStatus}}
	}
	firearms := make([]forms4473.FirearmSelection, 0, len(input.Firearms))
	if len(input.Firearms) > 100 || len(input.Reason) > 2000 {
		return formFailure(forms4473.ErrIncomplete)
	}
	for _, f := range input.Firearms {
		firearms = append(firearms, forms4473.FirearmSelection{FirearmID: f.FirearmID, PrivatelyMade: f.PrivatelyMade})
	}
	if !s.dependencies.MutationsEnabled {
		return denied("disabled", "Form mutations are disabled.", false)
	}
	payload := map[string]any{"organization_id": input.OrganizationID}
	if op != "forms4473_create" {
		payload["expected_version"] = input.ExpectedVersion
	}
	switch op {
	case "forms4473_void":
		payload["form_id"], payload["reason"] = input.FormID, input.Reason
	case "forms4473_create":
		payload["transaction_number"], payload["responses"], payload["firearms"] = input.TransactionNumber, input.Responses, input.Firearms
	case "forms4473_save":
		payload["form_id"], payload["responses"], payload["firearms"] = input.FormID, input.Responses, input.Firearms
	case "forms4473_record_nics":
		payload["form_id"], payload["nics"] = input.FormID, input.NICS
	case "forms4473_link_document":
		payload["form_id"], payload["document_id"] = input.FormID, input.DocumentID
	}
	return s.mutate(ctx, input.OrganizationID, "forms:write", op, payload, input.IdempotencyKey, input.ConfirmationToken, op == "forms4473_void",
		func(txctx context.Context, _ *inventory.Service) (any, error) {
			forms, err := s.formService(txctx, input.OrganizationID, "forms:write")
			if err != nil {
				return nil, err
			}
			if op != "forms4473_create" {
				if input.ExpectedVersion < 1 {
					return nil, forms4473.ErrIncomplete
				}
				var version int
				err := platformdb.Executor(txctx, s.dependencies.DB).QueryRowContext(txctx,
					`SELECT current_version FROM form_4473_records WHERE organization_id = ? AND id = ? FOR UPDATE`,
					input.OrganizationID, input.FormID).Scan(&version)
				if errors.Is(err, sql.ErrNoRows) {
					return nil, forms4473.ErrNotFound
				}
				if err != nil {
					return nil, err
				}
				if version != input.ExpectedVersion {
					return nil, inventory.ErrInventoryConflict
				}
			}
			switch op {
			case "forms4473_create":
				record, err := forms.CreateDraft(txctx, forms4473.DraftInput{TransactionNumber: input.TransactionNumber, Responses: input.Responses, Firearms: firearms}, paging)
				if err != nil {
					return nil, err
				}
				return formDTO(record, false), nil
			case "forms4473_save":
				record, err := forms.SaveDraft(txctx, input.FormID, input.Responses, firearms, paging)
				if err != nil {
					return nil, err
				}
				return formDTO(record, false), nil
			case "forms4473_record_nics":
				n := input.NICS
				check, err := forms.RecordNICS(txctx, input.FormID, forms4473.NICSInput{Status: n.Status, TransactionNumber: n.TransactionNumber, ContactedAt: n.ContactedAt, ResponseAt: n.ResponseAt,
					TransferAllowedAt: n.TransferAllowedAt, AdditionalDelayReceivedAt: n.AdditionalDelayReceivedAt, Under21NoResponse: n.Under21NoResponse, ExceptionReason: n.ExceptionReason})
				if err != nil {
					return nil, err
				}
				return formNICSDTO(check), nil
			case "forms4473_link_document":
				if err := forms.LinkDocument(txctx, input.FormID, input.DocumentID); err != nil {
					return nil, err
				}
				return map[string]any{"form_id": input.FormID, "document_id": input.DocumentID, "linked": true}, nil
			case "forms4473_void":
				if err := forms.Void(txctx, input.FormID, input.Reason); err != nil {
					return nil, err
				}
				return map[string]any{"form_id": input.FormID, "voided": true}, nil
			default:
				return nil, forms4473.ErrForbidden
			}
		})
}

func formDocumentDTO(d forms4473.LinkedDocument) map[string]any {
	return map[string]any{"id": d.ID, "filename": d.Filename, "content_type": d.ContentType, "sha256": d.SHA256, "linked_at": d.LinkedAt}
}

func formNICSDTO(n forms4473.NICSCheck) map[string]any {
	return map[string]any{"id": n.ID, "status": n.Status, "transaction_number": n.TransactionNumber, "contacted_at": n.ContactedAt,
		"response_at": n.ResponseAt, "transfer_allowed_at": n.TransferAllowedAt, "additional_delay_received_at": n.AdditionalDelayReceivedAt,
		"under_21_no_response": n.Under21NoResponse, "exception_reason": n.ExceptionReason, "created_at": n.CreatedAt}
}

func formDTO(r forms4473.Record, includeResponses bool) map[string]any {
	result := map[string]any{"id": r.ID, "definition_version": r.DefinitionVersion, "definition_status": r.DefinitionStatus,
		"status": r.Status, "current_version": r.CurrentVersion, "transaction_number": r.TransactionNumber, "created_at": r.CreatedAt,
		"transferee_certified_at": r.TransfereeCertifiedAt, "finalized_at": r.FinalizedAt, "voided_at": r.VoidedAt, "retention_until": r.RetentionUntil}
	if !includeResponses {
		return result
	}
	// Responses is the domain's explicitly JSON-tagged input contract, not its
	// persistence envelope (which contains ciphertext, nonces and audit metadata).
	result["responses"], result["response_sha256"] = r.Responses, r.ResponseSHA256
	firearms := make([]map[string]any, 0, len(r.Firearms))
	for _, f := range r.Firearms {
		firearms = append(firearms, map[string]any{"position": f.Position, "firearm_id": f.FirearmID, "firearm_version": f.FirearmVersion,
			"manufacturer": f.Manufacturer, "importer": f.Importer, "model": f.Model, "serial_number": f.SerialNumber, "firearm_type": f.FirearmType, "caliber": f.Caliber, "privately_made": f.PrivatelyMade})
	}
	checks := make([]map[string]any, 0, len(r.NICSChecks))
	for _, n := range r.NICSChecks {
		checks = append(checks, formNICSDTO(n))
	}
	documents := make([]map[string]any, 0, len(r.Documents))
	for _, d := range r.Documents {
		documents = append(documents, formDocumentDTO(d))
	}
	signatures := make([]map[string]any, 0, len(r.Signatures))
	for _, sig := range r.Signatures {
		signatures = append(signatures, map[string]any{"id": sig.ID, "form_version": sig.FormVersion, "signer_role": sig.SignerRole, "signer_name": sig.SignerName, "signed_at": sig.SignedAt})
	}
	result["firearms"], result["nics_checks"], result["documents"], result["signatures"] = firearms, checks, documents, signatures
	return result
}
