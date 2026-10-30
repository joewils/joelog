package forms4473

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/auditlog"
	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

const retainedIndefinitely = "9999-12-31T23:59:59Z"

var (
	ErrForbidden    = errors.New("Form 4473 access denied")
	ErrNotFound     = errors.New("Form 4473 not found")
	ErrInvalidState = errors.New("Form 4473 lifecycle transition is invalid")
	ErrIncomplete   = errors.New("Form 4473 is incomplete")
	ErrIntegrity    = errors.New("Form 4473 response integrity check failed")
	ErrFirearmInUse = errors.New("firearm is already attached to an active Form 4473")
)

type Transferee struct {
	FullName         string `json:"full_name"`
	Address          string `json:"address"`
	City             string `json:"city"`
	State            string `json:"state"`
	PostalCode       string `json:"postal_code"`
	County           string `json:"county"`
	ResidenceInCity  string `json:"residence_in_city_limits"`
	BirthDate        string `json:"birth_date"`
	BirthPlace       string `json:"birth_place"`
	Sex              string `json:"sex"`
	Height           string `json:"height"`
	Weight           string `json:"weight"`
	Citizenship      string `json:"citizenship"`
	AlienNumber      string `json:"alien_number,omitempty"`
	SocialSecurity   string `json:"social_security_number,omitempty"`
	UPIN             string `json:"upin,omitempty"`
	Ethnicity        string `json:"ethnicity"`
	Race             string `json:"race"`
	EligibilityNotes string `json:"eligibility_notes,omitempty"`
}

type TransferorReview struct {
	TransferDate    string `json:"transfer_date,omitempty"`
	TransactionType string `json:"transaction_type,omitempty"`
	LicenseID       string `json:"license_id,omitempty"`
	PermitNumber    string `json:"permit_number,omitempty"`
	ExceptionReason string `json:"exception_reason,omitempty"`
}

type Responses struct {
	SectionB    Transferee        `json:"section_b"`
	Eligibility map[string]string `json:"section_b_eligibility"`
	SectionD    TransferorReview  `json:"section_d"`
}

type FirearmSelection struct {
	FirearmID     string
	PrivatelyMade bool
}

type DraftInput struct {
	TransactionNumber string
	Responses         Responses
	Firearms          []FirearmSelection
}

type CorrectionInput struct {
	Reason     string
	SignerName string
	Responses  Responses
	Firearms   []FirearmSelection
}

type NICSInput struct {
	Status                    string
	TransactionNumber         string
	ContactedAt               string
	ResponseAt                string
	TransferAllowedAt         string
	AdditionalDelayReceivedAt string
	Under21NoResponse         bool
	ExceptionReason           string
}

type Record struct {
	ID                    string
	DefinitionVersion     string
	DefinitionStatus      string
	Status                string
	CurrentVersion        int
	TransactionNumber     string
	CreatedBy             string
	CreatedAt             string
	TransfereeCertifiedAt string
	FinalizedAt           string
	VoidedAt              string
	RetentionUntil        string
	ResponseSHA256        string
	Responses             Responses
	Firearms              []Firearm
	Signatures            []Signature
	NICSChecks            []NICSCheck
	Documents             []LinkedDocument
}

type Firearm struct {
	Position       int
	FirearmID      string
	FirearmVersion int
	Manufacturer   string
	Importer       string
	Model          string
	SerialNumber   string
	FirearmType    string
	Caliber        string
	PrivatelyMade  bool
}

type Signature struct {
	ID          string
	FormVersion int
	SignerRole  string
	SignerName  string
	Attestation string
	SignedAt    string
}

type NICSCheck struct {
	ID                        string
	Status                    string
	TransactionNumber         string
	ContactedAt               string
	ResponseAt                string
	TransferAllowedAt         string
	AdditionalDelayReceivedAt string
	Under21NoResponse         bool
	ExceptionReason           string
	CreatedAt                 string
}

type LinkedDocument struct {
	ID          string
	Filename    string
	ContentType string
	SHA256      string
	LinkedAt    string
}

type Service struct {
	store   *platformdb.TenantStore
	actorID string
	role    organizations.Role
	aead    cipher.AEAD
	random  io.Reader
	now     func() time.Time
}

func NewService(store *platformdb.TenantStore, actorID string, role organizations.Role, encryptionKey []byte) (*Service, error) {
	if store == nil {
		return nil, errors.New("tenant store is required")
	}
	actor, err := uuid.Parse(actorID)
	if err != nil || actor.String() != actorID {
		return nil, errors.New("actor ID must be a canonical UUID")
	}
	if role != organizations.RoleOwner && role != organizations.RoleAdmin && role != organizations.RoleCollaborator && role != organizations.RoleGuest {
		return nil, errors.New("actor role is invalid")
	}
	if len(encryptionKey) != 32 {
		return nil, errors.New("Form 4473 encryption key must contain exactly 32 bytes")
	}
	block, err := aes.NewCipher(encryptionKey)
	if err != nil {
		return nil, fmt.Errorf("create Form 4473 cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create Form 4473 authenticated encryption: %w", err)
	}
	return &Service{store: store, actorID: actorID, role: role, aead: aead, random: rand.Reader, now: time.Now}, nil
}

func (service *Service) CreateDraft(ctx context.Context, input DraftInput, pages ...platformdb.Page) (Record, error) {
	if !service.role.CanWriteInventory() {
		return Record{}, ErrForbidden
	}
	input.TransactionNumber = strings.TrimSpace(input.TransactionNumber)
	if len(input.TransactionNumber) > 100 {
		return Record{}, errors.New("transaction number must not exceed 100 characters")
	}
	if err := validateResponses(input.Responses, false); err != nil {
		return Record{}, err
	}
	if len(input.Firearms) == 0 {
		return Record{}, fmt.Errorf("%w: select at least one firearm", ErrIncomplete)
	}
	formID, err := uuid.NewV7()
	if err != nil {
		return Record{}, fmt.Errorf("generate Form 4473 ID: %w", err)
	}
	plaintext, digest, ciphertext, nonce, err := service.encryptResponses(formID.String(), 1, input.Responses)
	if err != nil {
		return Record{}, err
	}
	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.store.DB(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Record{}, fmt.Errorf("begin Form 4473 draft: %w", err)
	}
	defer rollback()
	if err := service.ensureDefinition(ctx, tx); err != nil {
		return Record{}, err
	}
	if err := service.ensureFirearmsAvailable(ctx, tx, input.Firearms, ""); err != nil {
		return Record{}, err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO form_4473_records (organization_id, id, definition_version, transaction_number, created_by_user_id, retention_until)
		VALUES (?, ?, ?, NULLIF(?, ''), ?, ?)
	`, service.store.OrganizationID(), formID.String(), CurrentDefinition.Version, input.TransactionNumber, service.actorID, retainedIndefinitely)
	if err != nil {
		return Record{}, fmt.Errorf("create Form 4473 record: %w", err)
	}
	if err := service.insertVersion(ctx, tx, formID.String(), 1, "created", "", ciphertext, nonce, digest, input.Firearms); err != nil {
		return Record{}, err
	}
	if err := service.appendAudit(ctx, tx, "form_4473.created", formID.String(), map[string]any{
		"definition_version": CurrentDefinition.Version, "response_sha256": hex.EncodeToString(digest), "firearms": len(input.Firearms),
	}); err != nil {
		return Record{}, err
	}
	if err := commit(); err != nil {
		return Record{}, fmt.Errorf("commit Form 4473 draft: %w", err)
	}
	_ = plaintext
	return service.Get(ctx, formID.String(), pages...)
}

func (service *Service) SaveDraft(ctx context.Context, formID string, responses Responses, firearms []FirearmSelection, pages ...platformdb.Page) (Record, error) {
	if !service.role.CanWriteInventory() {
		return Record{}, ErrForbidden
	}
	formID, err := canonicalUUID(formID, "Form 4473 ID")
	if err != nil {
		return Record{}, err
	}
	if err := validateResponses(responses, false); err != nil {
		return Record{}, err
	}
	if len(firearms) == 0 {
		return Record{}, fmt.Errorf("%w: select at least one firearm", ErrIncomplete)
	}
	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.store.DB(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Record{}, fmt.Errorf("begin Form 4473 save: %w", err)
	}
	defer rollback()
	var currentVersion int
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT current_version, status FROM form_4473_records WHERE organization_id = ? AND id = ? FOR UPDATE`, service.store.OrganizationID(), formID).Scan(&currentVersion, &status); errors.Is(err, sql.ErrNoRows) {
		return Record{}, ErrNotFound
	} else if err != nil {
		return Record{}, fmt.Errorf("load Form 4473 draft: %w", err)
	}
	if status != "draft" {
		return Record{}, ErrInvalidState
	}
	if err := service.ensureFirearmsAvailable(ctx, tx, firearms, formID); err != nil {
		return Record{}, err
	}
	nextVersion := currentVersion + 1
	_, digest, ciphertext, nonce, err := service.encryptResponses(formID, nextVersion, responses)
	if err != nil {
		return Record{}, err
	}
	if err := service.insertVersion(ctx, tx, formID, nextVersion, "draft_saved", "", ciphertext, nonce, digest, firearms); err != nil {
		return Record{}, err
	}
	result, err := tx.ExecContext(ctx, `UPDATE form_4473_records SET current_version = ? WHERE organization_id = ? AND id = ? AND current_version = ? AND status = 'draft'`, nextVersion, service.store.OrganizationID(), formID, currentVersion)
	if err != nil {
		return Record{}, fmt.Errorf("advance Form 4473 version: %w", err)
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return Record{}, errors.New("Form 4473 was changed concurrently")
	}
	if err := service.appendAudit(ctx, tx, "form_4473.draft_saved", formID, map[string]any{"version": nextVersion, "response_sha256": hex.EncodeToString(digest)}); err != nil {
		return Record{}, err
	}
	if err := commit(); err != nil {
		return Record{}, fmt.Errorf("commit Form 4473 save: %w", err)
	}
	return service.Get(ctx, formID, pages...)
}

func (service *Service) CertifyTransferee(ctx context.Context, formID, signerName string) error {
	return service.certify(ctx, formID, signerName, "transferee")
}

func (service *Service) Finalize(ctx context.Context, formID, signerName string) error {
	return service.certify(ctx, formID, signerName, "transferor")
}

func (service *Service) certify(ctx context.Context, formID, signerName, signerRole string) error {
	if !service.role.CanWriteInventory() {
		return ErrForbidden
	}
	formID, err := canonicalUUID(formID, "Form 4473 ID")
	if err != nil {
		return err
	}
	signerName = strings.TrimSpace(signerName)
	if len(signerName) < 2 || len(signerName) > 160 {
		return errors.New("signer name must be between 2 and 160 characters")
	}
	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.store.DB(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin Form 4473 certification: %w", err)
	}
	defer rollback()
	var version int
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT current_version, status FROM form_4473_records WHERE organization_id = ? AND id = ? FOR UPDATE`, service.store.OrganizationID(), formID).Scan(&version, &status); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return fmt.Errorf("load Form 4473 certification: %w", err)
	}
	expectedStatus, nextStatus, attestation, timestampColumn := "draft", "transferee_certified", TransfereeAttestation, "transferee_certified_at"
	if signerRole == "transferor" {
		expectedStatus, nextStatus, attestation, timestampColumn = "transferee_certified", "finalized", TransferorAttestation, "finalized_at"
	}
	if status != expectedStatus {
		return ErrInvalidState
	}
	if signerRole == "transferor" {
		var nicsStatus string
		if err := tx.QueryRowContext(ctx, `SELECT status FROM form_4473_nics_checks WHERE organization_id = ? AND form_id = ? ORDER BY created_at DESC, id DESC LIMIT 1`, service.store.OrganizationID(), formID).Scan(&nicsStatus); errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: record a NICS result or exemption", ErrIncomplete)
		} else if err != nil {
			return fmt.Errorf("load Form 4473 NICS result: %w", err)
		}
		if nicsStatus != "proceed" && nicsStatus != "exempt" {
			return fmt.Errorf("%w: latest NICS result does not allow finalization", ErrInvalidState)
		}
	}
	responses, responseHash, err := service.readResponses(ctx, tx, formID, version)
	if err != nil {
		return err
	}
	if err := validateResponses(responses, true); err != nil {
		return err
	}
	if signerRole == "transferor" && strings.TrimSpace(responses.SectionD.TransferDate) == "" {
		return fmt.Errorf("%w: Section D transfer date is required", ErrIncomplete)
	}
	snapshotHash, err := service.snapshotDigest(ctx, tx, formID, version, responseHash)
	if err != nil {
		return err
	}
	signatureID, _ := uuid.NewV7()
	ciphertext, nonce, err := service.encryptValue(formID, version, signerRole, signerName)
	if err != nil {
		return err
	}
	now := service.now().UTC().Format(time.RFC3339Nano)
	_, err = tx.ExecContext(ctx, `
		INSERT INTO form_4473_signatures (organization_id, id, form_id, form_version, signer_role, signer_name_ciphertext, signer_name_nonce, attestation, signed_content_sha256, signed_by_user_id, signed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, service.store.OrganizationID(), signatureID.String(), formID, version, signerRole, ciphertext, nonce, attestation, snapshotHash, service.actorID, now)
	if err != nil {
		return fmt.Errorf("record Form 4473 certification: %w", err)
	}
	query := `UPDATE form_4473_records SET status = ?, ` + timestampColumn + ` = ? WHERE organization_id = ? AND id = ? AND status = ? AND current_version = ?`
	result, err := tx.ExecContext(ctx, query, nextStatus, now, service.store.OrganizationID(), formID, expectedStatus, version)
	if err != nil {
		return fmt.Errorf("advance Form 4473 certification: %w", err)
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return errors.New("Form 4473 was changed concurrently")
	}
	if err := service.appendAudit(ctx, tx, "form_4473."+nextStatus, formID, map[string]any{"version": version, "snapshot_sha256": hex.EncodeToString(snapshotHash)}); err != nil {
		return err
	}
	if err := commit(); err != nil {
		return fmt.Errorf("commit Form 4473 certification: %w", err)
	}
	return nil
}

func (service *Service) RecordNICS(ctx context.Context, formID string, input NICSInput) (NICSCheck, error) {
	if !service.role.CanWriteInventory() {
		return NICSCheck{}, ErrForbidden
	}
	formID, err := canonicalUUID(formID, "Form 4473 ID")
	if err != nil {
		return NICSCheck{}, err
	}
	input.Status = strings.ToLower(strings.TrimSpace(input.Status))
	allowed := map[string]bool{"pending": true, "proceed": true, "delayed": true, "denied": true, "cancelled": true, "exempt": true}
	if !allowed[input.Status] {
		return NICSCheck{}, errors.New("NICS status is invalid")
	}
	for field, value := range map[string]string{"contacted date": input.ContactedAt, "response date": input.ResponseAt, "transfer allowed date": input.TransferAllowedAt, "additional delay date": input.AdditionalDelayReceivedAt} {
		if value != "" {
			if _, err := time.Parse("2006-01-02", value); err != nil {
				return NICSCheck{}, fmt.Errorf("%s must be a valid date", field)
			}
		}
	}
	if input.Status == "exempt" && strings.TrimSpace(input.ExceptionReason) == "" {
		return NICSCheck{}, errors.New("NICS exemption reason is required")
	}
	id, _ := uuid.NewV7()
	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.store.DB(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return NICSCheck{}, fmt.Errorf("begin NICS event: %w", err)
	}
	defer rollback()
	var formStatus string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM form_4473_records WHERE organization_id = ? AND id = ? FOR UPDATE`, service.store.OrganizationID(), formID).Scan(&formStatus); errors.Is(err, sql.ErrNoRows) {
		return NICSCheck{}, ErrNotFound
	} else if err != nil {
		return NICSCheck{}, err
	}
	if formStatus != "transferee_certified" {
		return NICSCheck{}, ErrInvalidState
	}
	nics := NICSCheck{ID: id.String(), Status: input.Status, TransactionNumber: strings.TrimSpace(input.TransactionNumber), ContactedAt: input.ContactedAt, ResponseAt: input.ResponseAt, TransferAllowedAt: input.TransferAllowedAt, AdditionalDelayReceivedAt: input.AdditionalDelayReceivedAt, Under21NoResponse: input.Under21NoResponse, ExceptionReason: strings.TrimSpace(input.ExceptionReason)}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO form_4473_nics_checks (organization_id, id, form_id, status, transaction_number, contacted_at, response_at, transfer_allowed_at, additional_delay_received_at, under_21_no_response, exception_reason, recorded_by_user_id)
		VALUES (?, ?, ?, ?, NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), ?, NULLIF(?, ''), ?)
	`, service.store.OrganizationID(), nics.ID, formID, nics.Status, nics.TransactionNumber, nics.ContactedAt, nics.ResponseAt, nics.TransferAllowedAt, nics.AdditionalDelayReceivedAt, boolInt(nics.Under21NoResponse), nics.ExceptionReason, service.actorID)
	if err != nil {
		return NICSCheck{}, fmt.Errorf("record NICS event: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `SELECT created_at FROM form_4473_nics_checks WHERE organization_id = ? AND id = ?`, service.store.OrganizationID(), nics.ID).Scan(&nics.CreatedAt); err != nil {
		return NICSCheck{}, fmt.Errorf("load NICS event creation time: %w", err)
	}
	if err := service.appendAudit(ctx, tx, "form_4473.nics_recorded", formID, map[string]any{"status": nics.Status, "event_id": nics.ID}); err != nil {
		return NICSCheck{}, err
	}
	if err := commit(); err != nil {
		return NICSCheck{}, fmt.Errorf("commit NICS event: %w", err)
	}
	return nics, nil
}

func (service *Service) Correct(ctx context.Context, formID string, input CorrectionInput) (Record, error) {
	if service.role != organizations.RoleOwner && service.role != organizations.RoleAdmin {
		return Record{}, ErrForbidden
	}
	formID, err := canonicalUUID(formID, "Form 4473 ID")
	if err != nil {
		return Record{}, err
	}
	input.Reason = strings.TrimSpace(input.Reason)
	if len(input.Reason) < 3 || len(input.Reason) > 500 {
		return Record{}, errors.New("correction reason must be between 3 and 500 characters")
	}
	if err := validateResponses(input.Responses, true); err != nil {
		return Record{}, err
	}
	if len(input.Firearms) == 0 {
		return Record{}, fmt.Errorf("%w: select at least one firearm", ErrIncomplete)
	}
	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.store.DB(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Record{}, fmt.Errorf("begin Form 4473 correction: %w", err)
	}
	defer rollback()
	var version int
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT current_version, status FROM form_4473_records WHERE organization_id = ? AND id = ? FOR UPDATE`, service.store.OrganizationID(), formID).Scan(&version, &status); errors.Is(err, sql.ErrNoRows) {
		return Record{}, ErrNotFound
	} else if err != nil {
		return Record{}, err
	}
	if status != "finalized" {
		return Record{}, ErrInvalidState
	}
	if err := service.ensureFirearmsAvailable(ctx, tx, input.Firearms, formID); err != nil {
		return Record{}, err
	}
	nextVersion := version + 1
	_, digest, ciphertext, nonce, err := service.encryptResponses(formID, nextVersion, input.Responses)
	if err != nil {
		return Record{}, err
	}
	if err := service.insertVersion(ctx, tx, formID, nextVersion, "correction", input.Reason, ciphertext, nonce, digest, input.Firearms); err != nil {
		return Record{}, err
	}
	snapshotHash, err := service.snapshotDigest(ctx, tx, formID, nextVersion, digest)
	if err != nil {
		return Record{}, err
	}
	signatureID, _ := uuid.NewV7()
	signerCiphertext, signerNonce, err := service.encryptValue(formID, nextVersion, "correction", strings.TrimSpace(input.SignerName))
	if err != nil {
		return Record{}, err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO form_4473_signatures (organization_id, id, form_id, form_version, signer_role, signer_name_ciphertext, signer_name_nonce, attestation, signed_content_sha256, signed_by_user_id, signed_at)
		VALUES (?, ?, ?, ?, 'correction', ?, ?, ?, ?, ?, ?)
	`, service.store.OrganizationID(), signatureID.String(), formID, nextVersion, signerCiphertext, signerNonce, CorrectionAttestation, snapshotHash, service.actorID, service.now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return Record{}, fmt.Errorf("sign Form 4473 correction: %w", err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE form_4473_records SET current_version = ? WHERE organization_id = ? AND id = ? AND current_version = ? AND status = 'finalized'`, nextVersion, service.store.OrganizationID(), formID, version)
	if err != nil {
		return Record{}, fmt.Errorf("advance Form 4473 correction: %w", err)
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return Record{}, errors.New("Form 4473 was changed concurrently")
	}
	if err := service.appendAudit(ctx, tx, "form_4473.corrected", formID, map[string]any{"version": nextVersion, "reason": input.Reason, "snapshot_sha256": hex.EncodeToString(snapshotHash)}); err != nil {
		return Record{}, err
	}
	if err := commit(); err != nil {
		return Record{}, fmt.Errorf("commit Form 4473 correction: %w", err)
	}
	return service.Get(ctx, formID)
}

func (service *Service) Void(ctx context.Context, formID, reason string) error {
	if service.role != organizations.RoleOwner && service.role != organizations.RoleAdmin {
		return ErrForbidden
	}
	formID, err := canonicalUUID(formID, "Form 4473 ID")
	if err != nil {
		return err
	}
	reason = strings.TrimSpace(reason)
	if len(reason) < 3 || len(reason) > 500 {
		return errors.New("void reason must be between 3 and 500 characters")
	}
	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.store.DB(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer rollback()
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM form_4473_records WHERE organization_id = ? AND id = ? FOR UPDATE`, service.store.OrganizationID(), formID).Scan(&status); errors.Is(err, sql.ErrNoRows) || status == "voided" {
		return ErrNotFound
	} else if err != nil {
		return fmt.Errorf("load Form 4473 for void: %w", err)
	}
	now := service.now().UTC().Format(time.RFC3339Nano)
	result, err := tx.ExecContext(ctx, `UPDATE form_4473_records SET status = 'voided', voided_at = ? WHERE organization_id = ? AND id = ? AND status = ?`, now, service.store.OrganizationID(), formID, status)
	if err != nil {
		return fmt.Errorf("void Form 4473: %w", err)
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return ErrNotFound
	}
	if err := service.appendAudit(ctx, tx, "form_4473.voided", formID, map[string]any{"reason": reason}); err != nil {
		return err
	}
	if err := commit(); err != nil {
		return fmt.Errorf("commit Form 4473 void: %w", err)
	}
	return nil
}

func (service *Service) LinkDocument(ctx context.Context, formID, documentID string) error {
	if !service.role.CanWriteInventory() {
		return ErrForbidden
	}
	formID, err := canonicalUUID(formID, "Form 4473 ID")
	if err != nil {
		return err
	}
	documentID, err = canonicalUUID(documentID, "document ID")
	if err != nil {
		return err
	}
	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.store.DB(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer rollback()
	var eligible int
	err = tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM form_4473_records r
			JOIN form_4473_firearms f ON f.organization_id = r.organization_id AND f.form_id = r.id AND f.form_version = r.current_version
			JOIN documents d ON d.organization_id = f.organization_id AND d.id = ? AND d.firearm_id = f.firearm_id AND d.deleted_at IS NULL
			WHERE r.organization_id = ? AND r.id = ?
		)
	`, documentID, service.store.OrganizationID(), formID).Scan(&eligible)
	if err != nil || eligible != 1 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO form_4473_document_links (organization_id, form_id, document_id, linked_by_user_id) VALUES (?, ?, ?, ?)`, service.store.OrganizationID(), formID, documentID, service.actorID); err != nil {
		return fmt.Errorf("link Form 4473 document: %w", err)
	}
	if err := service.appendAudit(ctx, tx, "form_4473.document_linked", formID, map[string]any{"document_id": documentID}); err != nil {
		return err
	}
	return commit()
}

func (service *Service) AvailableDocuments(ctx context.Context, formID string, pages ...platformdb.Page) ([]LinkedDocument, error) {
	if service.role == organizations.RoleGuest {
		return nil, ErrForbidden
	}
	formID, err := canonicalUUID(formID, "Form 4473 ID")
	if err != nil {
		return nil, err
	}
	query, err := platformdb.PageQuery(`
		SELECT d.id, d.original_filename, d.content_type, d.content_sha256, d.created_at
		FROM form_4473_records r
		JOIN form_4473_firearms f ON f.organization_id = r.organization_id AND f.form_id = r.id AND f.form_version = r.current_version
		JOIN documents d ON d.organization_id = f.organization_id AND d.firearm_id = f.firearm_id AND d.deleted_at IS NULL
		LEFT JOIN form_4473_document_links l ON l.organization_id = r.organization_id AND l.form_id = r.id AND l.document_id = d.id
		WHERE r.organization_id = ? AND r.id = ? AND l.document_id IS NULL
		ORDER BY d.created_at DESC, d.id DESC
	`, pages...)
	if err != nil {
		return nil, err
	}
	rows, err := platformdb.Executor(ctx, service.store.DB()).QueryContext(ctx, query, service.store.OrganizationID(), formID)
	if err != nil {
		return nil, fmt.Errorf("list available Form 4473 documents: %w", err)
	}
	defer rows.Close()
	var documents []LinkedDocument
	for rows.Next() {
		var document LinkedDocument
		var digest []byte
		if err := rows.Scan(&document.ID, &document.Filename, &document.ContentType, &digest, &document.LinkedAt); err != nil {
			return nil, err
		}
		document.SHA256 = hex.EncodeToString(digest)
		documents = append(documents, document)
	}
	return documents, rows.Err()
}

func (service *Service) Get(ctx context.Context, formID string, pages ...platformdb.Page) (Record, error) {
	if service.role == organizations.RoleGuest {
		return Record{}, ErrForbidden
	}
	formID, err := canonicalUUID(formID, "Form 4473 ID")
	if err != nil {
		return Record{}, err
	}
	var record Record
	db := platformdb.Executor(ctx, service.store.DB())
	err = db.QueryRowContext(ctx, `
		SELECT r.id, r.definition_version, d.approval_status, r.status, r.current_version,
		       COALESCE(r.transaction_number, ''), r.created_by_user_id, r.created_at,
		       COALESCE(r.transferee_certified_at, ''), COALESCE(r.finalized_at, ''), COALESCE(r.voided_at, ''), r.retention_until
		FROM form_4473_records r
		JOIN form_4473_definitions d ON d.organization_id = r.organization_id AND d.version = r.definition_version
		WHERE r.organization_id = ? AND r.id = ?
	`, service.store.OrganizationID(), formID).Scan(&record.ID, &record.DefinitionVersion, &record.DefinitionStatus, &record.Status, &record.CurrentVersion, &record.TransactionNumber, &record.CreatedBy, &record.CreatedAt, &record.TransfereeCertifiedAt, &record.FinalizedAt, &record.VoidedAt, &record.RetentionUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return Record{}, ErrNotFound
	}
	if err != nil {
		return Record{}, fmt.Errorf("load Form 4473: %w", err)
	}
	responses, digest, err := service.readResponses(ctx, db, formID, record.CurrentVersion)
	if err != nil {
		return Record{}, err
	}
	record.Responses = responses
	record.ResponseSHA256 = hex.EncodeToString(digest)
	if record.Firearms, err = readFirearms(ctx, db, service.store.OrganizationID(), formID, record.CurrentVersion, pages...); err != nil {
		return Record{}, err
	}
	if record.Signatures, err = service.readSignatures(ctx, formID, pages...); err != nil {
		return Record{}, err
	}
	if record.NICSChecks, err = readNICS(ctx, db, service.store.OrganizationID(), formID, pages...); err != nil {
		return Record{}, err
	}
	if record.Documents, err = readDocuments(ctx, db, service.store.OrganizationID(), formID, pages...); err != nil {
		return Record{}, err
	}
	return record, nil
}

func (service *Service) List(ctx context.Context, pages ...platformdb.Page) ([]Record, error) {
	if service.role == organizations.RoleGuest {
		return nil, ErrForbidden
	}
	query, err := platformdb.PageQuery(`
		SELECT r.id, r.definition_version, d.approval_status, r.status, r.current_version,
		       COALESCE(r.transaction_number, ''), r.created_by_user_id, r.created_at,
		       COALESCE(r.transferee_certified_at, ''), COALESCE(r.finalized_at, ''), COALESCE(r.voided_at, ''), r.retention_until
		FROM form_4473_records r
		JOIN form_4473_definitions d ON d.organization_id = r.organization_id AND d.version = r.definition_version
		WHERE r.organization_id = ?
		ORDER BY r.created_at DESC, r.id DESC
	`, pages...)
	if err != nil {
		return nil, err
	}
	rows, err := platformdb.Executor(ctx, service.store.DB()).QueryContext(ctx, query, service.store.OrganizationID())
	if err != nil {
		return nil, fmt.Errorf("list Forms 4473: %w", err)
	}
	defer rows.Close()
	var records []Record
	for rows.Next() {
		var record Record
		if err := rows.Scan(&record.ID, &record.DefinitionVersion, &record.DefinitionStatus, &record.Status, &record.CurrentVersion, &record.TransactionNumber, &record.CreatedBy, &record.CreatedAt, &record.TransfereeCertifiedAt, &record.FinalizedAt, &record.VoidedAt, &record.RetentionUntil); err != nil {
			return nil, err
		}
		record.Firearms, err = readFirearms(ctx, platformdb.Executor(ctx, service.store.DB()), service.store.OrganizationID(), record.ID, record.CurrentVersion, pages...)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

type queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (service *Service) ensureDefinition(ctx context.Context, tx *sql.Tx) error {
	content, err := json.Marshal(CurrentDefinition)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(content)
	result, err := tx.ExecContext(ctx, `
		INSERT IGNORE INTO form_4473_definitions (organization_id, version, revision_date, approval_status, definition_json, definition_sha256, created_by_user_id)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, service.store.OrganizationID(), CurrentDefinition.Version, CurrentDefinition.RevisionDate, CurrentDefinition.ApprovalStatus, string(content), digest[:], service.actorID)
	if err != nil {
		return fmt.Errorf("register Form 4473 definition: %w", err)
	}
	if changed, _ := result.RowsAffected(); changed == 0 {
		var stored []byte
		if err := tx.QueryRowContext(ctx, `SELECT definition_sha256 FROM form_4473_definitions WHERE organization_id = ? AND version = ?`, service.store.OrganizationID(), CurrentDefinition.Version).Scan(&stored); err != nil || !equalBytes(stored, digest[:]) {
			return errors.New("stored Form 4473 definition does not match the application definition")
		}
	}
	return nil
}

func (service *Service) insertVersion(ctx context.Context, tx *sql.Tx, formID string, version int, kind, reason string, ciphertext, nonce, digest []byte, selections []FirearmSelection) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO form_4473_versions (organization_id, form_id, version, change_kind, correction_reason, response_ciphertext, response_nonce, response_sha256, created_by_user_id)
		VALUES (?, ?, ?, ?, NULLIF(?, ''), ?, ?, ?, ?)
	`, service.store.OrganizationID(), formID, version, kind, reason, ciphertext, nonce, digest, service.actorID)
	if err != nil {
		return fmt.Errorf("create Form 4473 version: %w", err)
	}
	seen := make(map[string]bool, len(selections))
	for index, selection := range selections {
		firearmID, err := canonicalUUID(selection.FirearmID, "firearm ID")
		if err != nil {
			return err
		}
		if seen[firearmID] {
			return errors.New("Form 4473 cannot contain the same firearm twice")
		}
		seen[firearmID] = true
		_, err = tx.ExecContext(ctx, `
			INSERT INTO form_4473_firearms (
				organization_id, form_id, form_version, position, firearm_id, firearm_version, manufacturer, importer,
				model, serial_number, firearm_type, caliber, privately_made
			)
			SELECT ?, ?, ?, ?, r.id, r.current_version, v.manufacturer, v.importer, v.model,
			       v.serial_number, v.firearm_type, v.caliber, ?
			FROM firearm_records r
			JOIN firearm_record_versions v ON v.organization_id = r.organization_id AND v.firearm_id = r.id AND v.version = r.current_version
			WHERE r.organization_id = ? AND r.id = ? AND r.status = 'on_hand'
		`, service.store.OrganizationID(), formID, version, index+1, boolInt(selection.PrivatelyMade), service.store.OrganizationID(), firearmID)
		if err != nil {
			return fmt.Errorf("snapshot Form 4473 firearm: %w", err)
		}
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM form_4473_firearms WHERE organization_id = ? AND form_id = ? AND form_version = ?`, service.store.OrganizationID(), formID, version).Scan(&count); err != nil || count != len(selections) {
		return fmt.Errorf("%w: one or more firearms are unavailable", ErrIncomplete)
	}
	return nil
}

func (service *Service) ensureFirearmsAvailable(ctx context.Context, tx *sql.Tx, selections []FirearmSelection, currentFormID string) error {
	firearmIDs := make([]string, 0, len(selections))
	seen := make(map[string]bool, len(selections))
	for _, selection := range selections {
		firearmID, err := canonicalUUID(selection.FirearmID, "firearm ID")
		if err != nil {
			return err
		}
		if seen[firearmID] {
			return errors.New("Form 4473 cannot contain the same firearm twice")
		}
		seen[firearmID] = true
		firearmIDs = append(firearmIDs, firearmID)
	}
	sort.Strings(firearmIDs)
	for _, firearmID := range firearmIDs {
		var firearmStatus string
		if err := tx.QueryRowContext(ctx, `SELECT status FROM firearm_records WHERE organization_id = ? AND id = ? FOR UPDATE`, service.store.OrganizationID(), firearmID).Scan(&firearmStatus); errors.Is(err, sql.ErrNoRows) || firearmStatus != "on_hand" {
			return fmt.Errorf("%w: one or more firearms are unavailable", ErrIncomplete)
		} else if err != nil {
			return err
		}
		var active int
		err := tx.QueryRowContext(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM form_4473_records r
				JOIN form_4473_firearms f ON f.organization_id = r.organization_id AND f.form_id = r.id AND f.form_version = r.current_version
				WHERE r.organization_id = ? AND f.firearm_id = ? AND r.status IN ('draft', 'transferee_certified') AND r.id != ?
			)
		`, service.store.OrganizationID(), firearmID, currentFormID).Scan(&active)
		if err != nil {
			return err
		}
		if active == 1 {
			return ErrFirearmInUse
		}
	}
	return nil
}

func (service *Service) encryptResponses(formID string, version int, responses Responses) ([]byte, []byte, []byte, []byte, error) {
	plaintext, err := json.Marshal(responses)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("encode Form 4473 responses: %w", err)
	}
	digest := sha256.Sum256(plaintext)
	nonce := make([]byte, service.aead.NonceSize())
	if _, err := io.ReadFull(service.random, nonce); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("generate Form 4473 nonce: %w", err)
	}
	ciphertext := service.aead.Seal(nil, nonce, plaintext, responseAAD(service.store.OrganizationID(), formID, version))
	return plaintext, digest[:], ciphertext, nonce, nil
}

func (service *Service) readResponses(ctx context.Context, db queryer, formID string, version int) (Responses, []byte, error) {
	var ciphertext, nonce, storedHash []byte
	if err := db.QueryRowContext(ctx, `SELECT response_ciphertext, response_nonce, response_sha256 FROM form_4473_versions WHERE organization_id = ? AND form_id = ? AND version = ?`, service.store.OrganizationID(), formID, version).Scan(&ciphertext, &nonce, &storedHash); err != nil {
		return Responses{}, nil, fmt.Errorf("load Form 4473 responses: %w", err)
	}
	plaintext, err := service.aead.Open(nil, nonce, ciphertext, responseAAD(service.store.OrganizationID(), formID, version))
	if err != nil {
		return Responses{}, nil, ErrIntegrity
	}
	digest := sha256.Sum256(plaintext)
	if !equalBytes(digest[:], storedHash) {
		return Responses{}, nil, ErrIntegrity
	}
	var responses Responses
	decoder := json.NewDecoder(strings.NewReader(string(plaintext)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&responses); err != nil {
		return Responses{}, nil, ErrIntegrity
	}
	return responses, storedHash, nil
}

func (service *Service) encryptValue(formID string, version int, purpose, value string) ([]byte, []byte, error) {
	value = strings.TrimSpace(value)
	if len(value) < 2 || len(value) > 160 {
		return nil, nil, errors.New("signer name must be between 2 and 160 characters")
	}
	nonce := make([]byte, service.aead.NonceSize())
	if _, err := io.ReadFull(service.random, nonce); err != nil {
		return nil, nil, err
	}
	aad := []byte(fmt.Sprintf("%s:%s:%d:%s", service.store.OrganizationID(), formID, version, purpose))
	return service.aead.Seal(nil, nonce, []byte(value), aad), nonce, nil
}

func (service *Service) readSignatures(ctx context.Context, formID string, pages ...platformdb.Page) ([]Signature, error) {
	query, err := platformdb.PageQuery(`
		SELECT id, form_version, signer_role, signer_name_ciphertext, signer_name_nonce, attestation, signed_at
		FROM form_4473_signatures WHERE organization_id = ? AND form_id = ? ORDER BY signed_at, id
	`, pages...)
	if err != nil {
		return nil, err
	}
	rows, err := platformdb.Executor(ctx, service.store.DB()).QueryContext(ctx, query, service.store.OrganizationID(), formID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var signatures []Signature
	for rows.Next() {
		var signature Signature
		var ciphertext, nonce []byte
		if err := rows.Scan(&signature.ID, &signature.FormVersion, &signature.SignerRole, &ciphertext, &nonce, &signature.Attestation, &signature.SignedAt); err != nil {
			return nil, err
		}
		aad := []byte(fmt.Sprintf("%s:%s:%d:%s", service.store.OrganizationID(), formID, signature.FormVersion, signature.SignerRole))
		plaintext, err := service.aead.Open(nil, nonce, ciphertext, aad)
		if err != nil {
			return nil, ErrIntegrity
		}
		signature.SignerName = string(plaintext)
		signatures = append(signatures, signature)
	}
	return signatures, rows.Err()
}

func readFirearms(ctx context.Context, db queryer, organizationID, formID string, version int, pages ...platformdb.Page) ([]Firearm, error) {
	query, err := platformdb.PageQuery(`
		SELECT position, firearm_id, firearm_version, manufacturer, COALESCE(importer, ''), model, serial_number, firearm_type, caliber, privately_made
		FROM form_4473_firearms WHERE organization_id = ? AND form_id = ? AND form_version = ? ORDER BY position
	`, pages...)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, query, organizationID, formID, version)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var firearms []Firearm
	for rows.Next() {
		var firearm Firearm
		var privatelyMade int
		if err := rows.Scan(&firearm.Position, &firearm.FirearmID, &firearm.FirearmVersion, &firearm.Manufacturer, &firearm.Importer, &firearm.Model, &firearm.SerialNumber, &firearm.FirearmType, &firearm.Caliber, &privatelyMade); err != nil {
			return nil, err
		}
		firearm.PrivatelyMade = privatelyMade == 1
		firearms = append(firearms, firearm)
	}
	return firearms, rows.Err()
}

func readNICS(ctx context.Context, db queryer, organizationID, formID string, pages ...platformdb.Page) ([]NICSCheck, error) {
	query, err := platformdb.PageQuery(`
		SELECT id, status, COALESCE(transaction_number, ''), COALESCE(contacted_at, ''), COALESCE(response_at, ''),
		       COALESCE(transfer_allowed_at, ''), COALESCE(additional_delay_received_at, ''), under_21_no_response,
		       COALESCE(exception_reason, ''), created_at
		FROM form_4473_nics_checks WHERE organization_id = ? AND form_id = ? ORDER BY created_at, id
	`, pages...)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, query, organizationID, formID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var checks []NICSCheck
	for rows.Next() {
		var check NICSCheck
		var noResponse int
		if err := rows.Scan(&check.ID, &check.Status, &check.TransactionNumber, &check.ContactedAt, &check.ResponseAt, &check.TransferAllowedAt, &check.AdditionalDelayReceivedAt, &noResponse, &check.ExceptionReason, &check.CreatedAt); err != nil {
			return nil, err
		}
		check.Under21NoResponse = noResponse == 1
		checks = append(checks, check)
	}
	return checks, rows.Err()
}

func readDocuments(ctx context.Context, db queryer, organizationID, formID string, pages ...platformdb.Page) ([]LinkedDocument, error) {
	query, err := platformdb.PageQuery(`
		SELECT d.id, d.original_filename, d.content_type, d.content_sha256, l.linked_at
		FROM form_4473_document_links l
		JOIN documents d ON d.organization_id = l.organization_id AND d.id = l.document_id
		WHERE l.organization_id = ? AND l.form_id = ? AND d.deleted_at IS NULL ORDER BY l.linked_at, d.id
	`, pages...)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, query, organizationID, formID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var documents []LinkedDocument
	for rows.Next() {
		var document LinkedDocument
		var digest []byte
		if err := rows.Scan(&document.ID, &document.Filename, &document.ContentType, &digest, &document.LinkedAt); err != nil {
			return nil, err
		}
		document.SHA256 = hex.EncodeToString(digest)
		documents = append(documents, document)
	}
	return documents, rows.Err()
}

func (service *Service) snapshotDigest(ctx context.Context, tx *sql.Tx, formID string, version int, responseHash []byte) ([]byte, error) {
	firearms, err := readFirearms(ctx, tx, service.store.OrganizationID(), formID, version)
	if err != nil {
		return nil, err
	}
	content, err := json.Marshal(struct {
		FormID       string    `json:"form_id"`
		Version      int       `json:"version"`
		Definition   string    `json:"definition"`
		ResponseHash string    `json:"response_sha256"`
		Firearms     []Firearm `json:"firearms"`
	}{formID, version, CurrentDefinition.Version, hex.EncodeToString(responseHash), firearms})
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(content)
	return digest[:], nil
}

func validateResponses(responses Responses, certification bool) error {
	fields := map[string]string{
		"full name": responses.SectionB.FullName, "address": responses.SectionB.Address, "city": responses.SectionB.City,
		"postal code": responses.SectionB.PostalCode, "county": responses.SectionB.County, "birth place": responses.SectionB.BirthPlace,
		"sex": responses.SectionB.Sex, "height": responses.SectionB.Height, "weight": responses.SectionB.Weight,
		"citizenship": responses.SectionB.Citizenship, "ethnicity": responses.SectionB.Ethnicity, "race": responses.SectionB.Race,
	}
	if certification {
		for name, value := range fields {
			if strings.TrimSpace(value) == "" {
				return fmt.Errorf("%w: %s is required", ErrIncomplete, name)
			}
		}
	}
	if value := strings.TrimSpace(responses.SectionB.FullName); len(value) > 160 {
		return errors.New("full name must not exceed 160 characters")
	}
	if state := strings.ToUpper(strings.TrimSpace(responses.SectionB.State)); state != "" && len(state) != 2 {
		return errors.New("state must contain two characters")
	}
	if responses.SectionB.ResidenceInCity != "" && responses.SectionB.ResidenceInCity != "yes" && responses.SectionB.ResidenceInCity != "no" && responses.SectionB.ResidenceInCity != "unknown" {
		return errors.New("city-limits response is invalid")
	}
	if responses.SectionB.BirthDate != "" {
		birthDate, err := time.Parse("2006-01-02", responses.SectionB.BirthDate)
		if err != nil || birthDate.After(time.Now().UTC()) {
			return errors.New("birth date is invalid")
		}
	} else if certification {
		return fmt.Errorf("%w: birth date is required", ErrIncomplete)
	}
	if len(responses.SectionB.SocialSecurity) > 20 || len(responses.SectionB.AlienNumber) > 40 || len(responses.SectionB.UPIN) > 40 || len(responses.SectionB.EligibilityNotes) > 1000 {
		return errors.New("a sensitive response exceeds its maximum length")
	}
	validAnswers := map[string]bool{"yes": true, "no": true, "n/a": true}
	for _, question := range CurrentDefinition.Questions {
		answer := strings.ToLower(strings.TrimSpace(responses.Eligibility[question.ID]))
		if certification && answer == "" {
			return fmt.Errorf("%w: answer %s is required", ErrIncomplete, question.ID)
		}
		if answer != "" && !validAnswers[answer] {
			return fmt.Errorf("answer %s must be yes, no, or n/a", question.ID)
		}
	}
	for questionID := range responses.Eligibility {
		found := false
		for _, question := range CurrentDefinition.Questions {
			found = found || question.ID == questionID
		}
		if !found {
			return fmt.Errorf("unknown eligibility question %s", questionID)
		}
	}
	if responses.SectionD.TransferDate != "" {
		if _, err := time.Parse("2006-01-02", responses.SectionD.TransferDate); err != nil {
			return errors.New("transfer date is invalid")
		}
	}
	return nil
}

func responseAAD(organizationID, formID string, version int) []byte {
	return []byte(fmt.Sprintf("%s:%s:%d:responses", organizationID, formID, version))
}

func canonicalUUID(value, field string) (string, error) {
	parsed, err := uuid.Parse(strings.TrimSpace(value))
	if err != nil || parsed.String() != value {
		return "", fmt.Errorf("%s must be a canonical UUID", field)
	}
	return parsed.String(), nil
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func equalBytes(first, second []byte) bool {
	if len(first) != len(second) {
		return false
	}
	var difference byte
	for index := range first {
		difference |= first[index] ^ second[index]
	}
	return difference == 0
}

func (service *Service) appendAudit(ctx context.Context, tx *sql.Tx, action, formID string, payload any) error {
	return auditlog.Append(ctx, tx, auditlog.Entry{OrganizationID: service.store.OrganizationID(), ActorUserID: service.actorID, Action: action, SubjectType: "form_4473", SubjectID: formID, Payload: payload, OccurredAt: service.now()})
}
