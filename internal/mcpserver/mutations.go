package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mutationInput[T any] struct {
	OrganizationID string `json:"organization_id"`
	Input          T      `json:"input"`
	IdempotencyKey string `json:"idempotency_key" jsonschema:"unique ASCII retry key; reuse only for exactly identical input"`
	Confirmation   string `json:"confirmation,omitempty" jsonschema:"short-lived token returned by prepare_confirmation for consequential actions"`
}

type locationUpdateInput struct {
	LocationID        string                  `json:"location_id"`
	ExpectedUpdatedAt string                  `json:"expected_updated_at"`
	Location          inventory.LocationInput `json:"location"`
}

type locationDeactivateInput struct {
	LocationID        string `json:"location_id"`
	ExpectedUpdatedAt string `json:"expected_updated_at"`
}

type possessionMutationInput struct {
	RecordID           string                     `json:"record_id"`
	ExpectedVersion    int64                      `json:"expected_version"`
	Status             inventory.PossessionStatus `json:"status"`
	LocationID         string                     `json:"location_id,omitempty"`
	CustodianContactID string                     `json:"custodian_contact_id,omitempty"`
	EffectiveAt        string                     `json:"effective_at" jsonschema:"RFC3339 timestamp including time zone"`
	Notes              string                     `json:"notes,omitempty"`
	CorrectsEventID    string                     `json:"corrects_event_id,omitempty"`
}

func addMutation[T any](s *Server, server *mcp.Server, name, description, scope string, consequential bool, run func(context.Context, *inventory.Service, T) (any, error)) {
	mcp.AddTool(server, &mcp.Tool{
		Name: name, Description: description,
		Annotations: &mcp.ToolAnnotations{
			DestructiveHint: boolPointer(consequential),
			IdempotentHint:  true, OpenWorldHint: boolPointer(false),
		},
	}, wrapEnvelope(func(ctx context.Context, req *mcp.CallToolRequest, input mutationInput[T]) (*mcp.CallToolResult, toolEnvelope, error) {
		if req == nil || req.Params == nil {
			return nil, toolEnvelope{}, errors.New("invalid mutation arguments")
		}
		decoder := json.NewDecoder(bytes.NewReader(req.Params.Arguments))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil {
			return nil, toolEnvelope{}, err
		}
		return nil, s.mutate(ctx, input.OrganizationID, scope, name, input.Input, input.IdempotencyKey, input.Confirmation, consequential,
			func(ctx context.Context, service *inventory.Service) (any, error) {
				return run(ctx, service, input.Input)
			}), nil
	}))
}

func (s *Server) registerMutationTools(server *mcp.Server) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "prepare_confirmation",
		Description: "Prepare a five-minute, single-use confirmation bound to this actor, collection, operation, and exact input. Not a legal attestation or proof of human consent.",
		InputSchema: map[string]any{
			"type": "object", "required": []string{"organization_id", "operation", "input"},
			"additionalProperties": false,
			"properties": map[string]any{
				"organization_id": map[string]any{"type": "string", "format": "uuid"},
				"operation":       map[string]any{"type": "string", "maxLength": 96},
				"input":           map[string]any{"type": "object", "description": "Exact mutation input, excluding idempotency key and confirmation."},
			},
		},
		Annotations: &mcp.ToolAnnotations{DestructiveHint: boolPointer(false), OpenWorldHint: boolPointer(false)},
	}, wrapEnvelope(s.prepareConfirmation))
	addMutation(s, server, "inventory_acquire", "Acquire a firearm using existing validation, plan limits, immutable snapshots, possession initialization, and audit history.", "inventory:write", false,
		func(ctx context.Context, service *inventory.Service, input inventory.AcquisitionInput) (any, error) {
			record, err := service.Acquire(ctx, input)
			return toRecordDTO(record), err
		})
	addMutation(s, server, "inventory_dispose", "Dispose of a firearm. Requires its current expected_version and a confirmation for the exact input.", "inventory:write", true,
		func(ctx context.Context, service *inventory.Service, input inventory.DispositionInput) (any, error) {
			if input.ExpectedVersion < 1 {
				return nil, inventory.ErrInventoryConflict
			}
			record, err := service.Dispose(ctx, input)
			return toRecordDTO(record), err
		})
	addMutation(s, server, "inventory_correct", "Append a corrected immutable firearm snapshot, with a reason, expected_version, and exact-input confirmation.", "inventory:write", true,
		func(ctx context.Context, service *inventory.Service, input inventory.CorrectionInput) (any, error) {
			if input.ExpectedVersion < 1 {
				return nil, inventory.ErrInventoryConflict
			}
			record, err := service.Correct(ctx, input)
			return toRecordDTO(record), err
		})
	addMutation(s, server, "contact_create", "Create a collection contact using the same validation and audit transaction as the web service.", "inventory:write", false,
		func(ctx context.Context, service *inventory.Service, input inventory.ContactInput) (any, error) {
			contact, err := service.CreateContact(ctx, input)
			return contactDTO(contact), err
		})
	addMutation(s, server, "license_create", "Create a license or personal collection license using existing inventory permissions and validation.", "inventory:write", false,
		func(ctx context.Context, service *inventory.Service, input inventory.LicenseInput) (any, error) {
			license, err := service.CreateLicense(ctx, input)
			return licenseDTO(license), err
		})
	addMutation(s, server, "book_create", "Create a bound book and initialize its record-number sequence atomically.", "inventory:write", false,
		func(ctx context.Context, service *inventory.Service, input inventory.BookInput) (any, error) {
			book, err := service.CreateBook(ctx, input)
			return bookDTO(book), err
		})
	addMutation(s, server, "location_create", "Create a storage location using existing location-management permissions and hierarchy validation.", "locations:manage", false,
		func(ctx context.Context, service *inventory.Service, input inventory.LocationInput) (any, error) {
			location, err := service.CreateLocation(ctx, input)
			return locationDTO(location), err
		})
	addMutation(s, server, "location_update", "Update a storage location only if expected_updated_at still matches inside the write transaction.", "locations:manage", false,
		func(ctx context.Context, service *inventory.Service, input locationUpdateInput) (any, error) {
			location, err := service.UpdateLocationChecked(ctx, input.LocationID, input.Location, input.ExpectedUpdatedAt)
			return locationDTO(location), err
		})
	addMutation(s, server, "location_deactivate", "Deactivate an unused location. Requires current expected_updated_at and exact-input confirmation.", "locations:manage", true,
		func(ctx context.Context, service *inventory.Service, input locationDeactivateInput) (any, error) {
			err := service.DeactivateLocationChecked(ctx, input.LocationID, input.ExpectedUpdatedAt)
			return map[string]any{"location_id": input.LocationID, "active": false}, err
		})
	addMutation(s, server, "possession_change", "Change physical possession with its expected version. Requires exact-input confirmation, including incident changes.", "possession:write", true,
		func(ctx context.Context, service *inventory.Service, input possessionMutationInput) (any, error) {
			if input.CorrectsEventID != "" {
				return nil, errors.New("use possession_correct to correct an event")
			}
			change, err := possessionChange(input)
			if err != nil {
				return nil, err
			}
			state, err := service.ChangePossession(ctx, change)
			return possessionDTO(state), err
		})
	addMutation(s, server, "possession_correct", "Append an immutable possession correction with an expected version and exact-input confirmation.", "possession:write", true,
		func(ctx context.Context, service *inventory.Service, input possessionMutationInput) (any, error) {
			change, err := possessionChange(input)
			if err != nil {
				return nil, err
			}
			state, err := service.CorrectPossession(ctx, inventory.CorrectPossessionInput{ChangePossessionInput: change, CorrectsEventID: input.CorrectsEventID})
			return possessionDTO(state), err
		})
	mcp.AddTool(server, &mcp.Tool{
		Name:        "inventory_clone_template",
		Description: "Read a safe acquisition template with only book and firearm descriptive fields. Never copies serial number, parties, dates, prices, possession, or disposition and does not create a record.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPointer(false)},
	}, wrapEnvelope(s.cloneTemplate))
}

func possessionChange(input possessionMutationInput) (inventory.ChangePossessionInput, error) {
	if input.ExpectedVersion < 1 {
		return inventory.ChangePossessionInput{}, inventory.ErrInventoryConflict
	}
	at, err := time.Parse(time.RFC3339Nano, input.EffectiveAt)
	if err != nil {
		return inventory.ChangePossessionInput{}, errors.New("effective_at must be an RFC3339 timestamp")
	}
	return inventory.ChangePossessionInput{
		RecordID: input.RecordID, ExpectedVersion: input.ExpectedVersion, Status: input.Status,
		LocationID: input.LocationID, CustodianContactID: input.CustodianContactID,
		EffectiveAt: at, Notes: input.Notes,
	}, nil
}

func (s *Server) cloneTemplate(ctx context.Context, req *mcp.CallToolRequest, input recordInput) (*mcp.CallToolResult, toolEnvelope, error) {
	if err := rejectUnknown(req, "organization_id", "record_id"); err != nil {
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
	service, err := inventory.NewService(store, info.UserID, organizations.Role(org.Role))
	if err != nil {
		return nil, mutationError(err), nil
	}
	template, err := service.CloneTemplate(ctx, input.RecordID)
	if err != nil {
		return nil, mutationError(err), nil
	}
	return nil, toolEnvelope{OK: true, Data: template}, nil
}
