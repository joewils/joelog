package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

type ContactType string

const (
	ContactPerson   ContactType = "person"
	ContactBusiness ContactType = "business"
)

type ContactInput struct {
	ContactType       ContactType `json:"contact_type"`
	DisplayName       string      `json:"display_name"`
	FFLNumber         string      `json:"ffl_number,omitempty"`
	FFLExpirationDate string      `json:"ffl_expiration_date,omitempty"`
	AddressLine1      string      `json:"address_line1"`
	AddressLine2      string      `json:"address_line2,omitempty"`
	City              string      `json:"city"`
	StateCode         string      `json:"state_code"`
	PostalCode        string      `json:"postal_code"`
	CountryCode       string      `json:"country_code,omitempty"`
}

type Contact struct {
	ID                string
	ContactType       ContactType
	DisplayName       string
	FFLNumber         string
	FFLExpirationDate string
	FFLStatus         string
	AddressLine1      string
	AddressLine2      string
	City              string
	StateCode         string
	PostalCode        string
	CountryCode       string
	CreatedAt         string
}

func (service *Service) CreateContact(ctx context.Context, input ContactInput) (Contact, error) {
	if !service.role.CanWriteInventory() {
		return Contact{}, ErrForbidden
	}
	normalized, err := normalizeContactInput(input)
	if err != nil {
		return Contact{}, err
	}
	id, err := uuid.NewV7()
	if err != nil {
		return Contact{}, fmt.Errorf("generate contact ID: %w", err)
	}
	contact := Contact{
		ID: id.String(), ContactType: normalized.ContactType, DisplayName: normalized.DisplayName,
		FFLNumber: normalized.FFLNumber, FFLExpirationDate: normalized.FFLExpirationDate,
		AddressLine1: normalized.AddressLine1, AddressLine2: normalized.AddressLine2,
		City: normalized.City, StateCode: normalized.StateCode, PostalCode: normalized.PostalCode,
		CountryCode: normalized.CountryCode,
	}
	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.store.DB(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Contact{}, fmt.Errorf("begin contact creation: %w", err)
	}
	defer rollback()
	_, err = tx.ExecContext(ctx, `
		INSERT INTO contacts (
			organization_id, id, contact_type, display_name, ffl_number, ffl_expiration_date,
			address_line1, address_line2, city, state_code, postal_code, country_code, created_by_user_id
		) VALUES (?, ?, ?, ?, NULLIF(?, ''), NULLIF(?, ''), ?, NULLIF(?, ''), ?, ?, ?, ?, ?)
	`, service.store.OrganizationID(), contact.ID, contact.ContactType, contact.DisplayName, contact.FFLNumber, contact.FFLExpirationDate,
		contact.AddressLine1, contact.AddressLine2, contact.City, contact.StateCode, contact.PostalCode,
		contact.CountryCode, service.actorID)
	if err != nil {
		if isDuplicateError(err) {
			return Contact{}, ErrDuplicate
		}
		return Contact{}, fmt.Errorf("create contact: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `
		SELECT created_at FROM contacts WHERE organization_id = ? AND id = ?
	`, service.store.OrganizationID(), contact.ID).Scan(&contact.CreatedAt); err != nil {
		return Contact{}, fmt.Errorf("read created contact: %w", err)
	}
	if err := service.appendAudit(ctx, tx, "contact.created", "contact", contact.ID, map[string]any{
		"contact_type": contact.ContactType,
		"display_name": contact.DisplayName,
		"has_ffl":      contact.FFLNumber != "",
	}); err != nil {
		return Contact{}, err
	}
	if err := commit(); err != nil {
		return Contact{}, fmt.Errorf("commit contact creation: %w", err)
	}
	contact.FFLStatus = service.fflStatus(contact.FFLExpirationDate)
	return contact, nil
}

func (service *Service) ListContacts(ctx context.Context, pages ...platformdb.Page) ([]Contact, error) {
	query, err := platformdb.PageQuery(`
		SELECT id, contact_type, display_name, COALESCE(ffl_number, ''), COALESCE(ffl_expiration_date, ''),
		       address_line1, COALESCE(address_line2, ''), city, state_code, postal_code, country_code, created_at
		FROM contacts
		WHERE organization_id = ?
		ORDER BY display_name COLLATE utf8mb4_unicode_ci, id
	`, pages...)
	if err != nil {
		return nil, err
	}
	rows, err := service.store.DB().QueryContext(ctx, query, service.store.OrganizationID())
	if err != nil {
		return nil, fmt.Errorf("list contacts: %w", err)
	}
	defer rows.Close()
	contacts := make([]Contact, 0)
	for rows.Next() {
		var contact Contact
		if err := rows.Scan(
			&contact.ID, &contact.ContactType, &contact.DisplayName, &contact.FFLNumber,
			&contact.FFLExpirationDate, &contact.AddressLine1, &contact.AddressLine2,
			&contact.City, &contact.StateCode, &contact.PostalCode, &contact.CountryCode, &contact.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan contact: %w", err)
		}
		contact.FFLStatus = service.fflStatus(contact.FFLExpirationDate)
		contacts = append(contacts, contact)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate contacts: %w", err)
	}
	return contacts, nil
}

func (service *Service) fflStatus(expirationDate string) string {
	if expirationDate == "" {
		return ""
	}
	expiresAt, err := time.Parse("2006-01-02", expirationDate)
	if err != nil {
		return ""
	}
	today := service.now().UTC().Truncate(24 * time.Hour)
	if expiresAt.Before(today) {
		return "expired"
	}
	if !expiresAt.After(today.AddDate(0, 0, 60)) {
		return "expiring"
	}
	return "current"
}

func normalizeContactInput(input ContactInput) (ContactInput, error) {
	if input.ContactType != ContactPerson && input.ContactType != ContactBusiness {
		return ContactInput{}, errors.New("contact type is invalid")
	}
	input.DisplayName = strings.TrimSpace(input.DisplayName)
	input.FFLNumber = strings.ToUpper(strings.TrimSpace(input.FFLNumber))
	input.FFLExpirationDate = strings.TrimSpace(input.FFLExpirationDate)
	input.AddressLine1 = strings.TrimSpace(input.AddressLine1)
	input.AddressLine2 = strings.TrimSpace(input.AddressLine2)
	input.City = strings.TrimSpace(input.City)
	input.StateCode = strings.ToUpper(strings.TrimSpace(input.StateCode))
	input.PostalCode = strings.TrimSpace(input.PostalCode)
	input.CountryCode = strings.ToUpper(strings.TrimSpace(input.CountryCode))
	if input.CountryCode == "" {
		input.CountryCode = "US"
	}
	if input.DisplayName == "" || len(input.DisplayName) > 160 {
		return ContactInput{}, errors.New("contact name must be between 1 and 160 characters")
	}
	if input.FFLNumber != "" && (len(input.FFLNumber) < 3 || len(input.FFLNumber) > 64) {
		return ContactInput{}, errors.New("contact FFL number must be between 3 and 64 characters")
	}
	if input.FFLExpirationDate != "" {
		if input.FFLNumber == "" {
			return ContactInput{}, errors.New("contact FFL expiration requires an FFL number")
		}
		if _, err := time.Parse("2006-01-02", input.FFLExpirationDate); err != nil {
			return ContactInput{}, errors.New("contact FFL expiration date is invalid")
		}
	}
	if input.AddressLine1 == "" || len(input.AddressLine1) > 200 || len(input.AddressLine2) > 200 {
		return ContactInput{}, errors.New("contact address is invalid")
	}
	if input.City == "" || len(input.City) > 100 {
		return ContactInput{}, errors.New("contact city is invalid")
	}
	if len(input.StateCode) != 2 || !asciiLetters(input.StateCode) {
		return ContactInput{}, errors.New("contact state code must contain two letters")
	}
	if input.PostalCode == "" || len(input.PostalCode) > 20 {
		return ContactInput{}, errors.New("contact postal code is invalid")
	}
	if len(input.CountryCode) != 2 || !asciiLetters(input.CountryCode) {
		return ContactInput{}, errors.New("contact country code must contain two letters")
	}
	return input, nil
}

func asciiLetters(value string) bool {
	for _, character := range value {
		if character < 'A' || character > 'Z' {
			return false
		}
	}
	return true
}
