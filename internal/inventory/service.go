package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/auditlog"
	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

var (
	ErrForbidden       = errors.New("inventory access denied")
	ErrLicenseNotFound = errors.New("license not found")
	ErrDuplicate       = errors.New("inventory record already exists")
	ErrLifetimeLimit   = errors.New("Starter plan lifetime firearm limit reached")
)

type LicenseType string

const (
	LicenseDealer       LicenseType = "dealer"
	LicenseManufacturer LicenseType = "manufacturer"
	LicenseImporter     LicenseType = "importer"
	LicenseCollector    LicenseType = "collector"
	LicensePersonal     LicenseType = "personal"
)

type BookCategory string

const (
	BookHandgun BookCategory = "handgun"
	BookLongGun BookCategory = "long_gun"
	BookNFA     BookCategory = "nfa"
	BookMixed   BookCategory = "mixed"
	BookCustom  BookCategory = "custom"
)

type LicenseInput struct {
	DisplayName     string      `json:"display_name"`
	LicenseNumber   string      `json:"license_number,omitempty"`
	LicenseType     LicenseType `json:"license_type"`
	ExpirationDate  string      `json:"expiration_date,omitempty"`
	PremisesAddress string      `json:"premises_address,omitempty"`
	City            string      `json:"city,omitempty"`
	StateCode       string      `json:"state_code,omitempty"`
	PostalCode      string      `json:"postal_code,omitempty"`
}

type License struct {
	ID              string
	DisplayName     string
	LicenseNumber   string
	LicenseType     LicenseType
	ExpirationDate  string
	PremisesAddress string
	City            string
	StateCode       string
	PostalCode      string
	CreatedAt       string
	Books           []BoundBook
}

type BookInput struct {
	LicenseID   string       `json:"license_id"`
	DisplayName string       `json:"display_name"`
	Category    BookCategory `json:"category"`
}

type BoundBook struct {
	ID               string
	LicenseID        string
	DisplayName      string
	Category         BookCategory
	Status           string
	NextRecordNumber int64
	CreatedAt        string
}

type Service struct {
	store   *platformdb.TenantStore
	actorID string
	role    organizations.Role
	now     func() time.Time
}

func NewService(store *platformdb.TenantStore, actorID string, role organizations.Role) (*Service, error) {
	if store == nil {
		return nil, errors.New("tenant store must not be nil")
	}
	parsedActorID, err := uuid.Parse(actorID)
	if err != nil || parsedActorID.String() != actorID {
		return nil, errors.New("actor ID must be a canonical UUID")
	}
	if role != organizations.RoleOwner && role != organizations.RoleAdmin && role != organizations.RoleCollaborator && role != organizations.RoleGuest {
		return nil, errors.New("actor role is invalid")
	}
	return &Service{store: store, actorID: actorID, role: role, now: time.Now}, nil
}

func (service *Service) CreateLicense(ctx context.Context, input LicenseInput) (License, error) {
	if !service.role.CanWriteInventory() {
		return License{}, ErrForbidden
	}
	normalized, err := normalizeLicenseInput(input)
	if err != nil {
		return License{}, err
	}
	id, err := uuid.NewV7()
	if err != nil {
		return License{}, fmt.Errorf("generate license ID: %w", err)
	}
	license := License{
		ID:              id.String(),
		DisplayName:     normalized.DisplayName,
		LicenseNumber:   normalized.LicenseNumber,
		LicenseType:     normalized.LicenseType,
		ExpirationDate:  normalized.ExpirationDate,
		PremisesAddress: normalized.PremisesAddress,
		City:            normalized.City,
		StateCode:       normalized.StateCode,
		PostalCode:      normalized.PostalCode,
	}
	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.store.DB(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return License{}, fmt.Errorf("begin license creation: %w", err)
	}
	defer rollback()
	_, err = tx.ExecContext(ctx, `
		INSERT INTO licenses (
			organization_id, id, display_name, license_number, license_type, expiration_date,
			premises_address, city, state_code, postal_code, created_by_user_id
		) VALUES (?, ?, ?, NULLIF(?, ''), ?, NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), ?)
	`, service.store.OrganizationID(), license.ID, license.DisplayName, license.LicenseNumber, license.LicenseType, license.ExpirationDate,
		license.PremisesAddress, license.City, license.StateCode, license.PostalCode, service.actorID)
	if err != nil {
		if isDuplicateError(err) {
			return License{}, ErrDuplicate
		}
		return License{}, fmt.Errorf("create license: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `
		SELECT created_at FROM licenses WHERE organization_id = ? AND id = ?
	`, service.store.OrganizationID(), license.ID).Scan(&license.CreatedAt); err != nil {
		return License{}, fmt.Errorf("read created license: %w", err)
	}
	if err := service.appendAudit(ctx, tx, "license.created", "license", license.ID, map[string]any{
		"display_name": license.DisplayName,
		"license_type": license.LicenseType,
	}); err != nil {
		return License{}, err
	}
	if err := commit(); err != nil {
		return License{}, fmt.Errorf("commit license creation: %w", err)
	}
	return license, nil
}

func (service *Service) CreateBook(ctx context.Context, input BookInput) (BoundBook, error) {
	if !service.role.CanWriteInventory() {
		return BoundBook{}, ErrForbidden
	}
	licenseID, displayName, category, err := normalizeBookInput(input)
	if err != nil {
		return BoundBook{}, err
	}
	id, err := uuid.NewV7()
	if err != nil {
		return BoundBook{}, fmt.Errorf("generate bound book ID: %w", err)
	}
	book := BoundBook{ID: id.String(), LicenseID: licenseID, DisplayName: displayName, Category: category, Status: "active", NextRecordNumber: 1}
	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.store.DB(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return BoundBook{}, fmt.Errorf("begin bound book creation: %w", err)
	}
	defer rollback()
	var licenseExists int
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM licenses WHERE organization_id = ? AND id = ?)`, service.store.OrganizationID(), licenseID).Scan(&licenseExists); err != nil {
		return BoundBook{}, fmt.Errorf("check bound book license: %w", err)
	}
	if licenseExists != 1 {
		return BoundBook{}, ErrLicenseNotFound
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO bound_books (organization_id, id, license_id, display_name, category, created_by_user_id)
		VALUES (?, ?, ?, ?, ?, ?)
	`, service.store.OrganizationID(), book.ID, book.LicenseID, book.DisplayName, book.Category, service.actorID)
	if err != nil {
		if isDuplicateError(err) {
			return BoundBook{}, ErrDuplicate
		}
		return BoundBook{}, fmt.Errorf("create bound book: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `
		SELECT created_at FROM bound_books WHERE organization_id = ? AND id = ?
	`, service.store.OrganizationID(), book.ID).Scan(&book.CreatedAt); err != nil {
		return BoundBook{}, fmt.Errorf("read created bound book: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO book_sequences (organization_id, book_id, next_record_number) VALUES (?, ?, 1)`, service.store.OrganizationID(), book.ID); err != nil {
		return BoundBook{}, fmt.Errorf("initialize bound book sequence: %w", err)
	}
	if err := service.appendAudit(ctx, tx, "bound_book.created", "bound_book", book.ID, map[string]any{
		"category":   book.Category,
		"license_id": book.LicenseID,
	}); err != nil {
		return BoundBook{}, err
	}
	if err := commit(); err != nil {
		return BoundBook{}, fmt.Errorf("commit bound book creation: %w", err)
	}
	return book, nil
}

func (service *Service) BootstrapPersonalCollection(ctx context.Context) (License, BoundBook, error) {
	if !service.role.CanWriteInventory() {
		return License{}, BoundBook{}, ErrForbidden
	}
	licenseID, err := uuid.NewV7()
	if err != nil {
		return License{}, BoundBook{}, fmt.Errorf("generate personal license ID: %w", err)
	}
	bookID, err := uuid.NewV7()
	if err != nil {
		return License{}, BoundBook{}, fmt.Errorf("generate personal book ID: %w", err)
	}
	license := License{ID: licenseID.String(), DisplayName: "Personal Collection", LicenseType: LicensePersonal}
	book := BoundBook{
		ID: bookID.String(), LicenseID: license.ID, DisplayName: "Personal Firearms",
		Category: BookMixed, Status: "active", NextRecordNumber: 1,
	}
	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.store.DB(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return License{}, BoundBook{}, fmt.Errorf("begin personal collection bootstrap: %w", err)
	}
	defer rollback()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO licenses (organization_id, id, display_name, license_type, created_by_user_id)
		VALUES (?, ?, ?, ?, ?)
	`, service.store.OrganizationID(), license.ID, license.DisplayName, license.LicenseType, service.actorID); err != nil {
		return License{}, BoundBook{}, fmt.Errorf("create personal license: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `
		SELECT created_at FROM licenses WHERE organization_id = ? AND id = ?
	`, service.store.OrganizationID(), license.ID).Scan(&license.CreatedAt); err != nil {
		return License{}, BoundBook{}, fmt.Errorf("read personal license: %w", err)
	}
	if err := service.appendAudit(ctx, tx, "license.created", "license", license.ID, map[string]any{
		"display_name": license.DisplayName,
		"license_type": license.LicenseType,
	}); err != nil {
		return License{}, BoundBook{}, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO bound_books (organization_id, id, license_id, display_name, category, created_by_user_id)
		VALUES (?, ?, ?, ?, ?, ?)
	`, service.store.OrganizationID(), book.ID, book.LicenseID, book.DisplayName, book.Category, service.actorID); err != nil {
		return License{}, BoundBook{}, fmt.Errorf("create personal bound book: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `
		SELECT created_at FROM bound_books WHERE organization_id = ? AND id = ?
	`, service.store.OrganizationID(), book.ID).Scan(&book.CreatedAt); err != nil {
		return License{}, BoundBook{}, fmt.Errorf("read personal bound book: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO book_sequences (organization_id, book_id, next_record_number) VALUES (?, ?, 1)`, service.store.OrganizationID(), book.ID); err != nil {
		return License{}, BoundBook{}, fmt.Errorf("initialize personal book sequence: %w", err)
	}
	if err := service.appendAudit(ctx, tx, "bound_book.created", "bound_book", book.ID, map[string]any{
		"category":   book.Category,
		"license_id": book.LicenseID,
	}); err != nil {
		return License{}, BoundBook{}, err
	}
	if err := commit(); err != nil {
		return License{}, BoundBook{}, fmt.Errorf("commit personal collection bootstrap: %w", err)
	}
	return license, book, nil
}

func (service *Service) ListLicenses(ctx context.Context) ([]License, error) {
	rows, err := service.store.DB().QueryContext(ctx, `
		SELECT l.id, l.display_name, COALESCE(l.license_number, ''), l.license_type,
		       COALESCE(l.expiration_date, ''), COALESCE(l.premises_address, ''),
		       COALESCE(l.city, ''), COALESCE(l.state_code, ''), COALESCE(l.postal_code, ''), l.created_at,
		       b.id, b.display_name, b.category, b.status, s.next_record_number, b.created_at
		FROM licenses l
		LEFT JOIN bound_books b ON b.organization_id = l.organization_id AND b.license_id = l.id
		LEFT JOIN book_sequences s ON s.organization_id = b.organization_id AND s.book_id = b.id
		WHERE l.organization_id = ?
		ORDER BY l.display_name COLLATE utf8mb4_unicode_ci, l.id, b.display_name COLLATE utf8mb4_unicode_ci, b.id
	`, service.store.OrganizationID())
	if err != nil {
		return nil, fmt.Errorf("list licenses and books: %w", err)
	}
	defer rows.Close()
	licenses := make([]License, 0)
	licenseIndexes := make(map[string]int)
	for rows.Next() {
		var license License
		var bookID, bookName, bookStatus, bookCreatedAt sql.NullString
		var bookCategory sql.NullString
		var nextRecordNumber sql.NullInt64
		if err := rows.Scan(
			&license.ID, &license.DisplayName, &license.LicenseNumber, &license.LicenseType,
			&license.ExpirationDate, &license.PremisesAddress, &license.City, &license.StateCode,
			&license.PostalCode, &license.CreatedAt, &bookID, &bookName, &bookCategory,
			&bookStatus, &nextRecordNumber, &bookCreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan license and book: %w", err)
		}
		index, exists := licenseIndexes[license.ID]
		if !exists {
			index = len(licenses)
			licenseIndexes[license.ID] = index
			licenses = append(licenses, license)
		}
		if bookID.Valid {
			licenses[index].Books = append(licenses[index].Books, BoundBook{
				ID: bookID.String, LicenseID: license.ID, DisplayName: bookName.String,
				Category: BookCategory(bookCategory.String), Status: bookStatus.String,
				NextRecordNumber: nextRecordNumber.Int64, CreatedAt: bookCreatedAt.String,
			})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate licenses and books: %w", err)
	}
	return licenses, nil
}

func (service *Service) appendAudit(ctx context.Context, tx *sql.Tx, action, subjectType, subjectID string, payload any) error {
	return auditlog.Append(ctx, tx, auditlog.Entry{
		OrganizationID: service.store.OrganizationID(), ActorUserID: service.actorID, Action: action, SubjectType: subjectType,
		SubjectID: subjectID, Payload: payload, OccurredAt: service.now(),
	})
}

func isDuplicateError(err error) bool {
	var databaseError *mysql.MySQLError
	return errors.As(err, &databaseError) && databaseError.Number == 1062
}

func normalizeLicenseInput(input LicenseInput) (LicenseInput, error) {
	input.DisplayName = strings.TrimSpace(input.DisplayName)
	if input.DisplayName == "" || len(input.DisplayName) > 120 {
		return LicenseInput{}, errors.New("license name must be between 1 and 120 characters")
	}
	if !validLicenseType(input.LicenseType) {
		return LicenseInput{}, errors.New("license type is invalid")
	}
	input.LicenseNumber = strings.ToUpper(strings.TrimSpace(input.LicenseNumber))
	if input.LicenseType != LicensePersonal && (len(input.LicenseNumber) < 3 || len(input.LicenseNumber) > 64) {
		return LicenseInput{}, errors.New("license number must be between 3 and 64 characters")
	}
	if input.LicenseType == LicensePersonal {
		input.LicenseNumber = ""
	}
	input.ExpirationDate = strings.TrimSpace(input.ExpirationDate)
	if input.ExpirationDate != "" {
		if _, err := time.Parse("2006-01-02", input.ExpirationDate); err != nil {
			return LicenseInput{}, errors.New("license expiration date is invalid")
		}
	}
	input.PremisesAddress = strings.TrimSpace(input.PremisesAddress)
	input.City = strings.TrimSpace(input.City)
	input.StateCode = strings.ToUpper(strings.TrimSpace(input.StateCode))
	input.PostalCode = strings.TrimSpace(input.PostalCode)
	if len(input.PremisesAddress) > 200 || len(input.City) > 100 || len(input.PostalCode) > 20 {
		return LicenseInput{}, errors.New("license address is too long")
	}
	if input.StateCode != "" && (len(input.StateCode) != 2 || input.StateCode[0] < 'A' || input.StateCode[0] > 'Z' || input.StateCode[1] < 'A' || input.StateCode[1] > 'Z') {
		return LicenseInput{}, errors.New("license state code must contain two letters")
	}
	return input, nil
}

func normalizeBookInput(input BookInput) (string, string, BookCategory, error) {
	licenseID, err := uuid.Parse(input.LicenseID)
	if err != nil || licenseID.String() != input.LicenseID {
		return "", "", "", errors.New("license ID must be a canonical UUID")
	}
	displayName := strings.TrimSpace(input.DisplayName)
	if displayName == "" || len(displayName) > 120 {
		return "", "", "", errors.New("bound book name must be between 1 and 120 characters")
	}
	if !validBookCategory(input.Category) {
		return "", "", "", errors.New("bound book category is invalid")
	}
	return licenseID.String(), displayName, input.Category, nil
}

func validLicenseType(value LicenseType) bool {
	return value == LicenseDealer || value == LicenseManufacturer || value == LicenseImporter || value == LicenseCollector || value == LicensePersonal
}

func validBookCategory(value BookCategory) bool {
	return value == BookHandgun || value == BookLongGun || value == BookNFA || value == BookMixed || value == BookCustom
}
