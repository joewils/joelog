package mcpserver

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/auditlog"
	"github.com/joewils/joeffl/internal/entitlements"
	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var mutationKeyPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
var errIdempotencyConflict = errors.New("idempotency key is bound to another input")
var errConfirmation = errors.New("confirmation is expired, consumed, or does not match")
var errPendingReceipt = errors.New("mutation receipt is incomplete")
var errMutationPlan = errors.New("current subscription does not permit this operation")

// canonicalMutationInput normalizes object ordering and whitespace, retaining
// exact JSON number representations rather than rounding through float64.
func canonicalMutationInput(input any) ([]byte, error) {
	raw, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	return json.Marshal(value)
}

func mutationError(err error) toolEnvelope {
	switch {
	case errors.Is(err, errIdempotencyConflict):
		return failed("idempotency_conflict", "This idempotency key was already used with different input.", false)
	case errors.Is(err, errConfirmation):
		return failed("confirmation_required", "Prepare a new confirmation for this exact operation and input.", false)
	case errors.Is(err, inventory.ErrInventoryConflict):
		return failed("stale_version", "The resource changed; reload it before preparing another mutation.", false)
	case errors.Is(err, errPendingReceipt):
		return failed("temporarily_unavailable", "This mutation has an incomplete receipt.", true)
	case errors.Is(err, errMutationPlan):
		return failed("plan_unavailable", "The current collection subscription does not permit this operation.", false)
	default:
		return mapDomainError(err)
	}
}

// mutate commits the receipt, consumed confirmation, domain change, and audit
// events together. Callbacks must join the context transaction, never start an
// independent database transaction or perform an external side effect.
func (s *Server) mutate(ctx context.Context, orgID, scope, operation string, input any, key, confirmation string, consequential bool, run func(context.Context, *inventory.Service) (any, error)) toolEnvelope {
	return s.mutateWithMode(ctx, orgID, scope, operation, input, key, confirmation, consequential, false, run)
}

func (s *Server) mutateAccount(ctx context.Context, scope, operation string, input any, key, confirmation string, consequential bool, run func(context.Context) (any, error)) toolEnvelope {
	return s.mutateWithMode(ctx, "", scope, operation, input, key, confirmation, consequential, true, func(ctx context.Context, _ *inventory.Service) (any, error) {
		return run(ctx)
	})
}

func (s *Server) mutateWithMode(ctx context.Context, orgID, scope, operation string, input any, key, confirmation string, consequential, account bool, run func(context.Context, *inventory.Service) (any, error)) toolEnvelope {
	info, err := s.tokenInfo(ctx)
	if err != nil {
		return failedFor(err)
	}
	var org organizations.Organization
	if account {
		if !hasScope(info, scope) {
			return failedFor(errMissingScope)
		}
		// Account operations occupy a separate operation namespace under the
		// actor's UUID; they never expand a delegated grant's collection consent.
		org.ID = info.UserID
	} else {
		info, org, err = s.resolveOrganization(ctx, orgID, scope)
		if err != nil {
			return failedFor(err)
		}
	}
	if !mutationKeyPattern.MatchString(key) || !mutationKeyPattern.MatchString(operation) || len(operation) > 96 {
		return failed("validation_failed", "An ASCII idempotency key of 1–128 characters is required.", false)
	}
	payload, err := canonicalMutationInput(input)
	if err != nil || len(payload) > 256<<10 {
		return failed("validation_failed", "Mutation input is invalid or too large.", false)
	}
	digest := sha256.Sum256(payload)
	var store *platformdb.TenantStore
	db := s.dependencies.DB
	if !account {
		store, err = s.dependencies.Tenants.OpenTenant(ctx, org.ID)
		if err != nil {
			return failed("temporarily_unavailable", "The collection is temporarily unavailable.", true)
		}
		defer store.Close()
		db = store.DB()
	}
	if db == nil {
		return failed("temporarily_unavailable", "The control database is unavailable.", true)
	}
	var result toolEnvelope
	err = platformdb.WithTransaction(ctx, db, func(txCtx context.Context, tx *sql.Tx) error {
		// Locks also serialize membership removal, account suspension, collection
		// suspension, and grant revocation against the actual commit.
		var role organizations.Role
		if account {
			var userID string
			if err := tx.QueryRowContext(txCtx, `SELECT id FROM users WHERE id = ? AND status = 'active' FOR UPDATE`, info.UserID).Scan(&userID); err != nil {
				return organizations.ErrForbidden
			}
		} else if err := tx.QueryRowContext(txCtx, `
			SELECT m.role FROM memberships m
			JOIN organizations o ON o.id = m.organization_id
			JOIN users u ON u.id = m.user_id
			WHERE m.organization_id = ? AND m.user_id = ?
			    AND o.status = 'active' AND u.status = 'active'
			FOR UPDATE
		`, org.ID, info.UserID).Scan(&role); err != nil {
			return organizations.ErrForbidden
		}
		if !account && !mutationRoleAllowed(role, operation) {
			return inventory.ErrForbidden
		}
		if !account {
			plan, err := entitlements.LoadForUpdate(txCtx, tx, org.ID, time.Now())
			if err != nil {
				return err
			}
			if operation == "collaboration_invite" && !plan.CanCollaborate {
				return errMutationPlan
			}
			if operation == "report_request" && plan.Plan == entitlements.PlanStarter {
				var report reportActionInput
				if err := json.Unmarshal(payload, &report); err != nil {
					return err
				}
				if report.Kind != "collection_inventory" || strings.ToLower(strings.TrimSpace(report.Format)) != "csv" {
					return errMutationPlan
				}
			}
		}
		grantID, _ := info.Extra["grant_id"].(string)
		var liveGrant string
		if err := tx.QueryRowContext(txCtx, `
			SELECT id FROM mcp_oauth_grants
			WHERE id = ? AND user_id = ? AND revoked_at IS NULL AND expires_at > ?
			FOR UPDATE
		`, grantID, info.UserID, time.Now().Unix()).Scan(&liveGrant); err != nil {
			return organizations.ErrForbidden
		}
		id := uuid.NewString()
		if _, err := tx.ExecContext(txCtx, `
			INSERT INTO mcp_mutation_receipts
			    (id, actor_user_id, organization_id, operation, idempotency_key,
			     input_digest, state, created_at)
			VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)
			ON DUPLICATE KEY UPDATE id = id
		`, id, info.UserID, org.ID, operation, key, digest[:], time.Now().Unix()); err != nil {
			return err
		}
		var existingID, state string
		var existingDigest, storedResult []byte
		if err := tx.QueryRowContext(txCtx, `
			SELECT id, input_digest, state, result_json FROM mcp_mutation_receipts
			WHERE actor_user_id = ? AND organization_id = ? AND operation = ? AND idempotency_key = ?
			FOR UPDATE
		`, info.UserID, org.ID, operation, key).Scan(&existingID, &existingDigest, &state, &storedResult); err != nil {
			return err
		}
		if !bytes.Equal(existingDigest, digest[:]) {
			return errIdempotencyConflict
		}
		if existingID != id {
			if state != "completed" || len(storedResult) == 0 {
				return errPendingReceipt
			}
			decoder := json.NewDecoder(bytes.NewReader(storedResult))
			decoder.UseNumber()
			return decoder.Decode(&result)
		}
		if consequential {
			tokenDigest := sha256.Sum256([]byte(confirmation))
			update, err := tx.ExecContext(txCtx, `
				UPDATE mcp_mutation_confirmations SET consumed_at = ?
				WHERE token_digest = ? AND actor_user_id = ? AND organization_id = ?
				    AND operation = ? AND input_digest = ? AND consumed_at IS NULL AND expires_at > ?
			`, time.Now().Unix(), tokenDigest[:], info.UserID, org.ID, operation, digest[:], time.Now().Unix())
			if err != nil {
				return err
			}
			if count, err := update.RowsAffected(); err != nil || count != 1 {
				return errConfirmation
			}
		}
		var service *inventory.Service
		if !account {
			service, err = inventory.NewService(store, info.UserID, role)
			if err != nil {
				return err
			}
		}
		clientID, _ := info.Extra["client_id"].(string)
		txCtx = auditlog.WithDelegation(txCtx, auditlog.Delegation{ClientID: clientID, GrantID: grantID, RequestID: id})
		value, err := run(txCtx, service)
		if err != nil {
			return err
		}
		result = toolEnvelope{OK: true, Data: value}
		encoded, err := json.Marshal(result)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(txCtx, `
			UPDATE mcp_mutation_receipts SET state = 'completed', result_json = ?, completed_at = ?
			WHERE id = ?
		`, string(encoded), time.Now().Unix(), id)
		return err
	})
	if err != nil {
		return mutationError(err)
	}
	if operation == "collaboration_invite" {
		// Delivery is outside the business transaction; the durable outbox
		// remains retryable if SMTP is unavailable or this process crashes.
		if _, err := s.deliverNotification(ctx); err != nil {
			s.notificationWarning(ctx, "Invitation notification attempt failed", "error_type", fmt.Sprintf("%T", err))
		}
	}
	return result
}

func mutationRoleAllowed(role organizations.Role, operation string) bool {
	switch {
	case strings.HasPrefix(operation, "location_"):
		return role.CanManageLocations()
	case operation == "possession_correct":
		return role.CanReportPossessionIncident()
	case strings.HasPrefix(operation, "collaboration_"):
		return role.CanManageMembers()
	case operation == "report_request", strings.HasPrefix(operation, "inspector_grant_"),
		operation == "forms4473_void", operation == "forms4473_correct":
		return role == organizations.RoleOwner || role == organizations.RoleAdmin
	case operation == "connection_revoke":
		return role != organizations.RoleInspector
	default:
		return role.CanWriteInventory()
	}
}

type confirmationInput struct {
	OrganizationID string          `json:"organization_id"`
	Operation      string          `json:"operation"`
	Input          json.RawMessage `json:"input" jsonschema:"the exact mutation payload, excluding idempotency key and confirmation"`
}

func confirmationScope(operation string) string {
	switch operation {
	case "inventory_dispose", "inventory_correct":
		return "inventory:write"
	case "possession_change", "possession_correct":
		return "possession:write"
	case "location_deactivate":
		return "locations:manage"
	case "collaboration_invite", "collaboration_revoke", "collaboration_remove":
		return "team:manage"
	case "collaboration_accept":
		return "invitations:accept"
	case "connection_revoke":
		return "connections:revoke"
	case "forms4473_correct", "forms4473_void":
		return "forms:write"
	case "audit_complete":
		return "audits:write"
	case "inspection_grant_create", "inspection_grant_revoke", "inspector_grant_create", "inspector_grant_revoke":
		return "inspectors:manage"
	default:
		return ""
	}
}

func confirmationPayload(operation string, raw json.RawMessage) ([]byte, error) {
	var input any
	switch operation {
	case "inventory_dispose":
		input = &inventory.DispositionInput{}
	case "inventory_correct":
		input = &inventory.CorrectionInput{}
	case "possession_change", "possession_correct":
		input = &possessionMutationInput{}
	case "location_deactivate":
		input = &locationDeactivateInput{}
	case "collaboration_invite":
		input = &inviteMutationInput{}
	case "collaboration_revoke":
		input = &invitationMutationInput{}
	case "collaboration_remove":
		input = &memberMutationInput{}
	case "collaboration_accept":
		input = &invitationAcceptInput{}
	case "connection_revoke":
		input = &connectionRevokeInput{}
	case "audit_complete", "inspector_grant_create", "inspector_grant_revoke":
		input = &reportActionInput{}
	default:
		return canonicalMutationInput(raw)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(input); err != nil {
		return nil, err
	}
	return canonicalMutationInput(input)
}

func (s *Server) prepareConfirmation(ctx context.Context, req *mcp.CallToolRequest, input confirmationInput) (*mcp.CallToolResult, toolEnvelope, error) {
	if err := rejectUnknown(req, "organization_id", "operation", "input"); err != nil {
		return nil, toolEnvelope{}, err
	}
	scope := confirmationScope(input.Operation)
	if scope == "" {
		return nil, failed("validation_failed", "This operation does not support confirmations.", false), nil
	}
	account := input.Operation == "connection_revoke" || input.Operation == "collaboration_accept"
	info, err := s.tokenInfo(ctx)
	if err != nil {
		return nil, failedFor(err), nil
	}
	var org organizations.Organization
	if account {
		if !hasScope(info, scope) {
			return nil, failedFor(errMissingScope), nil
		}
		if input.OrganizationID != info.UserID {
			return nil, failed("validation_failed", "Account confirmations require your user ID as organization_id.", false), nil
		}
		org.ID = info.UserID
	} else {
		info, org, err = s.resolveOrganization(ctx, input.OrganizationID, scope)
		if err != nil {
			return nil, failedFor(err), nil
		}
	}
	payload, err := confirmationPayload(input.Operation, input.Input)
	if err != nil || len(payload) > 256<<10 {
		return nil, failed("validation_failed", "The mutation payload is invalid or too large.", false), nil
	}
	db := s.dependencies.DB
	if !account {
		store, err := s.dependencies.Tenants.OpenTenant(ctx, org.ID)
		if err != nil {
			return nil, failed("temporarily_unavailable", "The collection is temporarily unavailable.", true), nil
		}
		defer store.Close()
		db = store.DB()
	}
	if db == nil {
		return nil, failed("temporarily_unavailable", "The control database is unavailable.", true), nil
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, failed("temporarily_unavailable", "Confirmation could not be generated.", true), nil
	}
	token := base64.RawURLEncoding.EncodeToString(random[:])
	tokenDigest, inputDigest := sha256.Sum256([]byte(token)), sha256.Sum256(payload)
	expiry := time.Now().Add(5 * time.Minute).Unix()
	if _, err := db.ExecContext(ctx, `
		INSERT INTO mcp_mutation_confirmations
		    (token_digest, actor_user_id, organization_id, operation, input_digest, expires_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, tokenDigest[:], info.UserID, org.ID, input.Operation, inputDigest[:], expiry); err != nil {
		return nil, failed("temporarily_unavailable", "Confirmation could not be stored.", true), nil
	}
	return nil, toolEnvelope{OK: true, Data: map[string]any{
		"confirmation": token, "expires_at": expiry, "operation": input.Operation,
		"notice": "This is a technical safeguard, not proof of human consent or a legal attestation.",
	}}, nil
}
