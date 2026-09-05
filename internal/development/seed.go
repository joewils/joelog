package development

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/administration"
	"github.com/joewils/joeffl/internal/entitlements"
	"github.com/joewils/joeffl/internal/identity"
	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
	"github.com/joewils/joeffl/internal/platform/database"
)

const (
	developmentPassword = "LongP@ssw0rd"
	organizationSlug    = "test-organization"
)

type SeedResult struct {
	OrganizationID  string `json:"organization_id"`
	Organization    string `json:"organization"`
	AdminEmail      string `json:"admin_email"`
	Collaborator    string `json:"collaborator_email"`
	FirearmsCreated int    `json:"firearms_created"`
	FirearmsTotal   int    `json:"firearms_total"`
}

type firearmSeed struct {
	serialNumber string
	manufacturer string
	model        string
	caliber      string
	firearmType  string
	date         string
	price        int64
	book         string
}

var developmentFirearms = []firearmSeed{
	{serialNumber: "DEV-R-001", manufacturer: "Ruger", model: "10/22 Carbine", caliber: ".22 LR", firearmType: "Rifle", date: "2026-01-03", price: 32900, book: "rifles"},
	{serialNumber: "DEV-R-002", manufacturer: "Smith & Wesson", model: "M&P15 Sport II", caliber: "5.56 NATO", firearmType: "Rifle", date: "2026-01-17", price: 74900, book: "rifles"},
	{serialNumber: "DEV-R-003", manufacturer: "Henry", model: "Big Boy", caliber: ".357 Magnum", firearmType: "Rifle", date: "2026-02-08", price: 99900, book: "rifles"},
	{serialNumber: "DEV-R-004", manufacturer: "Savage Arms", model: "110 Hunter", caliber: ".308 Winchester", firearmType: "Rifle", date: "2026-02-21", price: 82900, book: "rifles"},
	{serialNumber: "DEV-R-005", manufacturer: "CZ", model: "457 American", caliber: ".22 LR", firearmType: "Rifle", date: "2026-03-14", price: 64900, book: "rifles"},
	{serialNumber: "DEV-R-006", manufacturer: "Springfield Armory", model: "M1A Standard", caliber: ".308 Winchester", firearmType: "Rifle", date: "2026-04-04", price: 179900, book: "rifles"},
	{serialNumber: "DEV-R-007", manufacturer: "Marlin", model: "1895 Guide Gun", caliber: ".45-70 Government", firearmType: "Rifle", date: "2026-04-25", price: 119900, book: "rifles"},
	{serialNumber: "DEV-P-001", manufacturer: "Glock", model: "19 Gen5", caliber: "9mm", firearmType: "Pistol", date: "2026-05-09", price: 57900, book: "pistols"},
	{serialNumber: "DEV-P-002", manufacturer: "SIG Sauer", model: "P320 Compact", caliber: "9mm", firearmType: "Pistol", date: "2026-05-23", price: 64900, book: "pistols"},
	{serialNumber: "DEV-P-003", manufacturer: "Smith & Wesson", model: "Model 686", caliber: ".357 Magnum", firearmType: "Revolver", date: "2026-06-06", price: 94900, book: "pistols"},
	{serialNumber: "DEV-P-004", manufacturer: "Ruger", model: "Mark IV Target", caliber: ".22 LR", firearmType: "Pistol", date: "2026-06-20", price: 54900, book: "pistols"},
	{serialNumber: "DEV-P-005", manufacturer: "CZ", model: "75 B", caliber: "9mm", firearmType: "Pistol", date: "2026-07-11", price: 69900, book: "pistols"},
	{serialNumber: "DEV-P-006", manufacturer: "Colt", model: "1911 Government", caliber: ".45 ACP", firearmType: "Pistol", date: "2026-08-01", price: 109900, book: "pistols"},
}

func Seed(ctx context.Context, environment string, manager *database.MariaDBManager) (SeedResult, error) {
	if environment != "development" && environment != "test" {
		return SeedResult{}, errors.New("development seed is disabled outside development and test")
	}
	if manager == nil {
		return SeedResult{}, errors.New("database manager must not be nil")
	}

	auth, err := identity.NewAuthService(manager.Control())
	if err != nil {
		return SeedResult{}, fmt.Errorf("create development authentication service: %w", err)
	}
	admin, err := ensureUser(ctx, manager.Control(), auth, "joe@joecode.com", "Joe Admin")
	if err != nil {
		return SeedResult{}, err
	}
	collaborator, err := ensureUser(ctx, manager.Control(), auth, "amy@joecode.com", "Amy Collaborator")
	if err != nil {
		return SeedResult{}, err
	}
	if err := ensureSuperuser(ctx, manager, auth, admin.ID); err != nil {
		return SeedResult{}, err
	}
	organizationID, err := ensureOrganization(ctx, manager, admin.ID, collaborator.ID)
	if err != nil {
		return SeedResult{}, err
	}
	created, total, err := ensureInventory(ctx, manager, organizationID, admin.ID)
	if err != nil {
		return SeedResult{}, err
	}
	return SeedResult{
		OrganizationID: organizationID, Organization: "Test Organization",
		AdminEmail: admin.Email, Collaborator: collaborator.Email,
		FirearmsCreated: created, FirearmsTotal: total,
	}, nil
}

func ensureUser(ctx context.Context, db *sql.DB, auth *identity.AuthService, email, displayName string) (identity.User, error) {
	repository := identity.NewRepository(db)
	user, err := repository.UserByEmail(ctx, email)
	if errors.Is(err, identity.ErrUserNotFound) {
		user, err = auth.Register(ctx, identity.RegistrationInput{Email: email, DisplayName: displayName, Password: developmentPassword})
	} else if err == nil {
		if _, authErr := auth.Authenticate(ctx, email, developmentPassword); authErr != nil {
			return identity.User{}, fmt.Errorf("development user %s exists with a different password", email)
		}
	}
	if err != nil {
		return identity.User{}, fmt.Errorf("ensure development user %s: %w", email, err)
	}
	if !user.EmailVerifiedAt.Valid {
		token, err := auth.IssueEmailVerification(ctx, user.ID)
		if err != nil {
			return identity.User{}, fmt.Errorf("issue development verification for %s: %w", email, err)
		}
		if err := auth.VerifyEmail(ctx, token.Token); err != nil {
			return identity.User{}, fmt.Errorf("verify development user %s: %w", email, err)
		}
		user.EmailVerifiedAt = sql.NullString{String: formatTime(time.Now()), Valid: true}
	}
	return user, nil
}

func ensureSuperuser(ctx context.Context, manager *database.MariaDBManager, auth *identity.AuthService, userID string) error {
	service, err := administration.NewService(manager.Control(), auth, manager)
	if err != nil {
		return fmt.Errorf("create development administration service: %w", err)
	}
	grants, err := service.ListGrants(ctx)
	if err != nil {
		return fmt.Errorf("list development superuser grants: %w", err)
	}
	for _, grant := range grants {
		if grant.UserID == userID && !grant.RevokedAt.Valid {
			return nil
		}
	}
	if _, err := service.GrantSuperuser(ctx, userID, "", "Development seed operator", "development-seed"); err != nil {
		return fmt.Errorf("grant development superuser: %w", err)
	}
	return nil
}

func ensureOrganization(ctx context.Context, manager *database.MariaDBManager, adminID, collaboratorID string) (string, error) {
	var organizationID, status string
	err := manager.Control().QueryRowContext(ctx, `SELECT id, status FROM organizations WHERE slug = ?`, organizationSlug).Scan(&organizationID, &status)
	if errors.Is(err, sql.ErrNoRows) {
		generatedID, idErr := uuid.NewV7()
		if idErr != nil {
			return "", fmt.Errorf("generate development organization ID: %w", idErr)
		}
		organizationID = generatedID.String()
		_, err = manager.Control().ExecContext(ctx, `
			INSERT INTO organizations (id, slug, display_name, time_zone, status)
			VALUES (?, ?, 'Test Organization', 'UTC', 'provisioning')
		`, organizationID, organizationSlug)
	}
	if err != nil {
		return "", fmt.Errorf("ensure development organization: %w", err)
	}
	if status == "failed" {
		if _, err := manager.Control().ExecContext(ctx, `UPDATE organizations SET status = 'provisioning' WHERE id = ?`, organizationID); err != nil {
			return "", fmt.Errorf("retry development organization provisioning: %w", err)
		}
	}
	if err := manager.ProvisionOrganization(ctx, organizationID); err != nil {
		return "", fmt.Errorf("provision development organization: %w", err)
	}

	timestamp := formatTime(time.Now())
	tx, err := manager.Control().BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", fmt.Errorf("begin development membership setup: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `
		UPDATE organizations
		SET display_name = 'Test Organization', time_zone = 'UTC', status = 'active', updated_at = ?
		WHERE id = ?
	`, timestamp, organizationID); err != nil {
		return "", fmt.Errorf("activate development organization: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE organization_subscriptions
		SET plan = ?, status = 'active', current_period_end = NULL, updated_at = ?
		WHERE organization_id = ?
	`, entitlements.PlanCollectorPlus, timestamp, organizationID); err != nil {
		return "", fmt.Errorf("assign development organization plan: %w", err)
	}
	for _, membership := range []struct{ userID, role string }{{adminID, "owner"}, {collaboratorID, "collaborator"}} {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO memberships (organization_id, user_id, role, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?)
			ON DUPLICATE KEY UPDATE role = VALUES(role), updated_at = VALUES(updated_at)
		`, organizationID, membership.userID, membership.role, timestamp, timestamp); err != nil {
			return "", fmt.Errorf("ensure development %s membership: %w", membership.role, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit development membership setup: %w", err)
	}
	return organizationID, nil
}

func ensureInventory(ctx context.Context, manager *database.MariaDBManager, organizationID, adminID string) (int, int, error) {
	store, err := manager.ForOrganization(ctx, organizationID)
	if err != nil {
		return 0, 0, fmt.Errorf("open development organization: %w", err)
	}
	service, err := inventory.NewService(store, adminID, organizations.RoleOwner)
	if err != nil {
		return 0, 0, fmt.Errorf("create development inventory service: %w", err)
	}
	books, err := ensureBooks(ctx, service)
	if err != nil {
		return 0, 0, err
	}
	contact, err := ensureContact(ctx, service)
	if err != nil {
		return 0, 0, err
	}
	created := 0
	for _, firearm := range developmentFirearms {
		var exists int
		if err := store.DB().QueryRowContext(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM firearm_record_versions
				WHERE organization_id = ? AND serial_number = ?
			)
		`, organizationID, firearm.serialNumber).Scan(&exists); err != nil {
			return created, 0, fmt.Errorf("check development firearm %s: %w", firearm.serialNumber, err)
		}
		if exists == 1 {
			continue
		}
		price := firearm.price
		if _, err := service.Acquire(ctx, inventory.AcquisitionInput{
			BookID: books[firearm.book].ID, SerialNumber: firearm.serialNumber,
			Manufacturer: firearm.manufacturer, Model: firearm.model, Caliber: firearm.caliber,
			FirearmType: firearm.firearmType, AcquisitionDate: firearm.date,
			AcquisitionContactID: contact.ID, PurchasePriceCents: &price,
		}); err != nil {
			return created, 0, fmt.Errorf("seed development firearm %s: %w", firearm.serialNumber, err)
		}
		created++
	}
	var total int
	if err := store.DB().QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM firearm_records records
		JOIN firearm_record_versions versions
		  ON versions.organization_id = records.organization_id
		 AND versions.firearm_id = records.id
		 AND versions.version = records.current_version
		WHERE records.organization_id = ? AND versions.serial_number LIKE 'DEV-%'
	`, organizationID).Scan(&total); err != nil {
		return created, 0, fmt.Errorf("count development firearms: %w", err)
	}
	return created, total, nil
}

func ensureBooks(ctx context.Context, service *inventory.Service) (map[string]inventory.BoundBook, error) {
	licenses, err := service.ListLicenses(ctx)
	if err != nil {
		return nil, fmt.Errorf("list development books: %w", err)
	}
	var license inventory.License
	for _, candidate := range licenses {
		if candidate.DisplayName == "Test Collection" {
			license = candidate
			break
		}
	}
	if license.ID == "" {
		license, err = service.CreateLicense(ctx, inventory.LicenseInput{DisplayName: "Test Collection", LicenseType: inventory.LicensePersonal})
		if err != nil {
			return nil, fmt.Errorf("create development license: %w", err)
		}
	}
	books := make(map[string]inventory.BoundBook)
	for _, book := range license.Books {
		switch book.DisplayName {
		case "Test Rifles":
			books["rifles"] = book
		case "Test Pistols":
			books["pistols"] = book
		}
	}
	for _, desired := range []struct {
		key      string
		name     string
		category inventory.BookCategory
	}{{"rifles", "Test Rifles", inventory.BookLongGun}, {"pistols", "Test Pistols", inventory.BookHandgun}} {
		if books[desired.key].ID != "" {
			continue
		}
		book, err := service.CreateBook(ctx, inventory.BookInput{LicenseID: license.ID, DisplayName: desired.name, Category: desired.category})
		if err != nil {
			return nil, fmt.Errorf("create development book %s: %w", desired.name, err)
		}
		books[desired.key] = book
	}
	return books, nil
}

func ensureContact(ctx context.Context, service *inventory.Service) (inventory.Contact, error) {
	contacts, err := service.ListContacts(ctx)
	if err != nil {
		return inventory.Contact{}, fmt.Errorf("list development contacts: %w", err)
	}
	for _, contact := range contacts {
		if contact.DisplayName == "Development Seed Source" {
			return contact, nil
		}
	}
	contact, err := service.CreateContact(ctx, inventory.ContactInput{
		ContactType: inventory.ContactBusiness, DisplayName: "Development Seed Source",
		AddressLine1: "100 Test Bench Way", City: "Portland", StateCode: "OR", PostalCode: "97205", CountryCode: "US",
	})
	if err != nil {
		return inventory.Contact{}, fmt.Errorf("create development contact: %w", err)
	}
	return contact, nil
}

func formatTime(value time.Time) string {
	return value.UTC().Format("2006-01-02T15:04:05.000000Z")
}
