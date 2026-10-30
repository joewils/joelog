package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

var (
	ErrLocationNotFound = errors.New("storage location not found")
	ErrLocationInUse    = errors.New("storage location is in use")
)

type LocationKind string

const (
	LocationPremises  LocationKind = "premises"
	LocationContainer LocationKind = "container"
	LocationPosition  LocationKind = "position"
	LocationMobile    LocationKind = "mobile"
	LocationExternal  LocationKind = "external"
)

type LocationInput struct {
	ParentID     string       `json:"parent_id,omitempty"`
	Name         string       `json:"name"`
	Kind         LocationKind `json:"kind"`
	AddressLine1 string       `json:"address_line1,omitempty"`
	AddressLine2 string       `json:"address_line2,omitempty"`
	City         string       `json:"city,omitempty"`
	StateCode    string       `json:"state_code,omitempty"`
	PostalCode   string       `json:"postal_code,omitempty"`
	CountryCode  string       `json:"country_code,omitempty"`
	LicenseID    string       `json:"license_id,omitempty"`
	ContactID    string       `json:"contact_id,omitempty"`
}

type StorageLocation struct {
	ID           string
	ParentID     string
	Name         string
	Kind         LocationKind
	Path         string
	AddressLine1 string
	AddressLine2 string
	City         string
	StateCode    string
	PostalCode   string
	CountryCode  string
	LicenseID    string
	ContactID    string
	Active       bool
	CreatedAt    string
	UpdatedAt    string
}

func (service *Service) CreateLocation(ctx context.Context, input LocationInput) (StorageLocation, error) {
	if !service.role.CanManageLocations() {
		return StorageLocation{}, ErrForbidden
	}
	normalized, err := normalizeLocationInput(input)
	if err != nil {
		return StorageLocation{}, err
	}
	id, err := uuid.NewV7()
	if err != nil {
		return StorageLocation{}, fmt.Errorf("generate storage location ID: %w", err)
	}
	location := StorageLocation{
		ID: id.String(), ParentID: normalized.ParentID, Name: normalized.Name, Kind: normalized.Kind,
		AddressLine1: normalized.AddressLine1, AddressLine2: normalized.AddressLine2,
		City: normalized.City, StateCode: normalized.StateCode, PostalCode: normalized.PostalCode,
		CountryCode: normalized.CountryCode, LicenseID: normalized.LicenseID, ContactID: normalized.ContactID,
		Active: true,
	}
	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.store.DB(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return StorageLocation{}, fmt.Errorf("begin storage location creation: %w", err)
	}
	defer rollback()
	if normalized.ParentID != "" {
		depth, err := activeLocationDepth(ctx, tx, service.store.OrganizationID(), normalized.ParentID)
		if err != nil {
			return StorageLocation{}, err
		}
		if depth >= 6 {
			return StorageLocation{}, errors.New("storage location hierarchy cannot exceed six levels")
		}
	}
	if normalized.LicenseID != "" {
		if exists, err := rowExists(ctx, tx, `SELECT 1 FROM licenses WHERE organization_id = ? AND id = ?`, service.store.OrganizationID(), normalized.LicenseID); err != nil {
			return StorageLocation{}, err
		} else if !exists {
			return StorageLocation{}, ErrLicenseNotFound
		}
	}
	if normalized.ContactID != "" {
		if exists, err := contactExists(ctx, tx, service.store.OrganizationID(), normalized.ContactID); err != nil {
			return StorageLocation{}, err
		} else if !exists {
			return StorageLocation{}, ErrContactNotFound
		}
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO storage_locations (
			organization_id, id, parent_id, name, location_kind, address_line1, address_line2, city,
			state_code, postal_code, country_code, license_id, contact_id, created_by_user_id
		) VALUES (?, ?, NULLIF(?, ''), ?, ?, NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''),
		          NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), ?)
	`, service.store.OrganizationID(), location.ID, location.ParentID, location.Name, location.Kind, location.AddressLine1,
		location.AddressLine2, location.City, location.StateCode, location.PostalCode,
		location.CountryCode, location.LicenseID, location.ContactID, service.actorID)
	if err != nil {
		if isDuplicateError(err) {
			return StorageLocation{}, ErrDuplicate
		}
		return StorageLocation{}, fmt.Errorf("create storage location: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `
		SELECT created_at, updated_at
		FROM storage_locations
		WHERE organization_id = ? AND id = ?
	`, service.store.OrganizationID(), location.ID).Scan(&location.CreatedAt, &location.UpdatedAt); err != nil {
		return StorageLocation{}, fmt.Errorf("read created storage location: %w", err)
	}
	if err := service.appendAudit(ctx, tx, "storage_location.created", "storage_location", location.ID, map[string]any{
		"kind": location.Kind, "parent_id": location.ParentID,
	}); err != nil {
		return StorageLocation{}, err
	}
	if err := commit(); err != nil {
		return StorageLocation{}, fmt.Errorf("commit storage location creation: %w", err)
	}
	locations, err := service.ListLocations(ctx, true)
	if err != nil {
		return StorageLocation{}, err
	}
	for _, candidate := range locations {
		if candidate.ID == location.ID {
			return candidate, nil
		}
	}
	return StorageLocation{}, ErrLocationNotFound
}

func (service *Service) ListLocations(ctx context.Context, includeInactive bool) ([]StorageLocation, error) {
	if !service.role.CanViewLocations() {
		return nil, ErrForbidden
	}
	includeInactive = includeInactive && service.role.CanManageLocations()
	activeClause := " AND active = 1"
	if includeInactive {
		activeClause = ""
	}
	rows, err := platformdb.Executor(ctx, service.store.DB()).QueryContext(ctx, `
		SELECT id, COALESCE(parent_id, ''), name, location_kind,
		       COALESCE(address_line1, ''), COALESCE(address_line2, ''), COALESCE(city, ''),
		       COALESCE(state_code, ''), COALESCE(postal_code, ''), COALESCE(country_code, ''),
		       COALESCE(license_id, ''), COALESCE(contact_id, ''), active, created_at, updated_at
		FROM storage_locations
		WHERE organization_id = ?`+activeClause+`
		ORDER BY name COLLATE utf8mb4_unicode_ci, id
	`, service.store.OrganizationID())
	if err != nil {
		return nil, fmt.Errorf("list storage locations: %w", err)
	}
	defer rows.Close()
	locations := make([]StorageLocation, 0)
	for rows.Next() {
		var location StorageLocation
		if err := rows.Scan(
			&location.ID, &location.ParentID, &location.Name, &location.Kind,
			&location.AddressLine1, &location.AddressLine2, &location.City, &location.StateCode,
			&location.PostalCode, &location.CountryCode, &location.LicenseID, &location.ContactID,
			&location.Active, &location.CreatedAt, &location.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan storage location: %w", err)
		}
		locations = append(locations, location)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate storage locations: %w", err)
	}
	byID := make(map[string]*StorageLocation, len(locations))
	for index := range locations {
		byID[locations[index].ID] = &locations[index]
	}
	for index := range locations {
		locations[index].Path = locationPath(locations[index], byID)
		if !service.role.CanManageLocations() {
			locations[index].AddressLine1 = ""
			locations[index].AddressLine2 = ""
			locations[index].City = ""
			locations[index].StateCode = ""
			locations[index].PostalCode = ""
			locations[index].CountryCode = ""
			locations[index].LicenseID = ""
			locations[index].ContactID = ""
		}
	}
	return locations, nil
}

func (service *Service) UpdateLocation(ctx context.Context, locationID string, input LocationInput) (StorageLocation, error) {
	if !service.role.CanManageLocations() {
		return StorageLocation{}, ErrForbidden
	}
	locationID, err := canonicalUUID(locationID, "storage location ID")
	if err != nil {
		return StorageLocation{}, err
	}
	normalized, err := normalizeLocationInput(input)
	if err != nil {
		return StorageLocation{}, err
	}
	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.store.DB(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return StorageLocation{}, fmt.Errorf("begin storage location update: %w", err)
	}
	defer rollback()
	current, err := loadLocation(ctx, tx, service.store.OrganizationID(), locationID, true)
	if err != nil {
		return StorageLocation{}, err
	}
	if normalized.ParentID != current.ParentID || normalized.Kind != current.Kind {
		return StorageLocation{}, errors.New("storage location kind and parent cannot be changed")
	}
	if normalized.LicenseID != "" {
		if exists, err := rowExists(ctx, tx, `SELECT 1 FROM licenses WHERE organization_id = ? AND id = ?`, service.store.OrganizationID(), normalized.LicenseID); err != nil {
			return StorageLocation{}, err
		} else if !exists {
			return StorageLocation{}, ErrLicenseNotFound
		}
	}
	if normalized.ContactID != "" {
		if exists, err := contactExists(ctx, tx, service.store.OrganizationID(), normalized.ContactID); err != nil {
			return StorageLocation{}, err
		} else if !exists {
			return StorageLocation{}, ErrContactNotFound
		}
	}
	updatedAt := service.now().UTC().Format(timeFormat)
	_, err = tx.ExecContext(ctx, `
		UPDATE storage_locations
		SET name = ?, address_line1 = NULLIF(?, ''), address_line2 = NULLIF(?, ''), city = NULLIF(?, ''),
		    state_code = NULLIF(?, ''), postal_code = NULLIF(?, ''), country_code = NULLIF(?, ''),
		    license_id = NULLIF(?, ''), contact_id = NULLIF(?, ''), updated_at = ?
		WHERE organization_id = ? AND id = ? AND active = 1
	`, normalized.Name, normalized.AddressLine1, normalized.AddressLine2, normalized.City,
		normalized.StateCode, normalized.PostalCode, normalized.CountryCode,
		normalized.LicenseID, normalized.ContactID, updatedAt, service.store.OrganizationID(), locationID)
	if err != nil {
		if isDuplicateError(err) {
			return StorageLocation{}, ErrDuplicate
		}
		return StorageLocation{}, fmt.Errorf("update storage location: %w", err)
	}
	if err := service.appendAudit(ctx, tx, "storage_location.updated", "storage_location", locationID, map[string]any{
		"kind": normalized.Kind, "parent_id": normalized.ParentID,
	}); err != nil {
		return StorageLocation{}, err
	}
	if err := commit(); err != nil {
		return StorageLocation{}, fmt.Errorf("commit storage location update: %w", err)
	}
	locations, err := service.ListLocations(ctx, true)
	if err != nil {
		return StorageLocation{}, err
	}
	for _, location := range locations {
		if location.ID == locationID {
			return location, nil
		}
	}
	return StorageLocation{}, ErrLocationNotFound
}

func (service *Service) DeactivateLocation(ctx context.Context, locationID string) error {
	if !service.role.CanManageLocations() {
		return ErrForbidden
	}
	locationID, err := canonicalUUID(locationID, "storage location ID")
	if err != nil {
		return err
	}
	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.store.DB(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin storage location deactivation: %w", err)
	}
	defer rollback()
	if exists, err := rowExists(ctx, tx, `SELECT 1 FROM storage_locations WHERE organization_id = ? AND id = ? AND active = 1`, service.store.OrganizationID(), locationID); err != nil {
		return err
	} else if !exists {
		return ErrLocationNotFound
	}
	if exists, err := rowExists(ctx, tx, `
		SELECT 1 FROM storage_locations WHERE organization_id = ? AND parent_id = ? AND active = 1
		UNION ALL
		SELECT 1 FROM firearm_possession_states WHERE organization_id = ? AND current_location_id = ?
		LIMIT 1
	`, service.store.OrganizationID(), locationID, service.store.OrganizationID(), locationID); err != nil {
		return err
	} else if exists {
		return ErrLocationInUse
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE storage_locations SET active = 0, updated_at = ?
		WHERE organization_id = ? AND id = ?
	`, service.now().UTC().Format(timeFormat), service.store.OrganizationID(), locationID); err != nil {
		return fmt.Errorf("deactivate storage location: %w", err)
	}
	if err := service.appendAudit(ctx, tx, "storage_location.deactivated", "storage_location", locationID, map[string]any{}); err != nil {
		return err
	}
	if err := commit(); err != nil {
		return fmt.Errorf("commit storage location deactivation: %w", err)
	}
	return nil
}

func normalizeLocationInput(input LocationInput) (LocationInput, error) {
	input.Name = strings.TrimSpace(input.Name)
	input.AddressLine1 = strings.TrimSpace(input.AddressLine1)
	input.AddressLine2 = strings.TrimSpace(input.AddressLine2)
	input.City = strings.TrimSpace(input.City)
	input.StateCode = strings.ToUpper(strings.TrimSpace(input.StateCode))
	input.PostalCode = strings.TrimSpace(input.PostalCode)
	input.CountryCode = strings.ToUpper(strings.TrimSpace(input.CountryCode))
	if input.ParentID != "" {
		parsed, err := canonicalUUID(input.ParentID, "parent storage location ID")
		if err != nil {
			return LocationInput{}, err
		}
		input.ParentID = parsed
	}
	for name, value := range map[string]*string{"license ID": &input.LicenseID, "contact ID": &input.ContactID} {
		if *value != "" {
			parsed, err := canonicalUUID(*value, name)
			if err != nil {
				return LocationInput{}, err
			}
			*value = parsed
		}
	}
	if input.Name == "" || len(input.Name) > 160 {
		return LocationInput{}, errors.New("storage location name must be between 1 and 160 characters")
	}
	isChild := input.Kind == LocationContainer || input.Kind == LocationPosition
	if input.ParentID == "" && (isChild || input.Kind != LocationPremises && input.Kind != LocationMobile && input.Kind != LocationExternal) {
		return LocationInput{}, errors.New("root storage location kind is invalid")
	}
	if input.ParentID != "" && !isChild {
		return LocationInput{}, errors.New("nested storage location must be a container or position")
	}
	hasAddress := input.AddressLine1 != "" || input.AddressLine2 != "" || input.City != "" || input.StateCode != "" || input.PostalCode != ""
	if input.ParentID != "" && (hasAddress || input.LicenseID != "" || input.ContactID != "") {
		return LocationInput{}, errors.New("nested storage locations inherit root address and party metadata")
	}
	if hasAddress {
		if input.CountryCode == "" {
			input.CountryCode = "US"
		}
		if input.AddressLine1 == "" || len(input.AddressLine1) > 200 || len(input.AddressLine2) > 200 || input.City == "" || len(input.City) > 100 || len(input.StateCode) != 2 || !asciiLetters(input.StateCode) || input.PostalCode == "" || len(input.PostalCode) > 20 || len(input.CountryCode) != 2 || !asciiLetters(input.CountryCode) {
			return LocationInput{}, errors.New("storage location address is invalid")
		}
	} else {
		input.CountryCode = ""
	}
	return input, nil
}

func activeLocationDepth(ctx context.Context, tx *sql.Tx, organizationID, locationID string) (int, error) {
	var depth int
	err := tx.QueryRowContext(ctx, `
		WITH RECURSIVE ancestors(organization_id, id, parent_id, depth) AS (
			SELECT organization_id, id, parent_id, 1
			FROM storage_locations
			WHERE organization_id = ? AND id = ? AND active = 1
			UNION ALL
			SELECT locations.organization_id, locations.id, locations.parent_id, ancestors.depth + 1
			FROM storage_locations locations
			JOIN ancestors
			  ON ancestors.organization_id = locations.organization_id AND locations.id = ancestors.parent_id
			WHERE locations.organization_id = ?
		)
		SELECT COALESCE(MAX(depth), 0) FROM ancestors WHERE organization_id = ?
	`, organizationID, locationID, organizationID, organizationID).Scan(&depth)
	if err != nil {
		return 0, fmt.Errorf("load storage location hierarchy: %w", err)
	}
	if depth == 0 {
		return 0, ErrLocationNotFound
	}
	return depth, nil
}

func rowExists(ctx context.Context, tx *sql.Tx, query string, args ...any) (bool, error) {
	var marker int
	err := tx.QueryRowContext(ctx, query, args...).Scan(&marker)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check inventory reference: %w", err)
	}
	return true, nil
}

func locationPath(location StorageLocation, byID map[string]*StorageLocation) string {
	parts := []string{location.Name}
	seen := map[string]bool{location.ID: true}
	for location.ParentID != "" {
		parent := byID[location.ParentID]
		if parent == nil || seen[parent.ID] {
			break
		}
		seen[parent.ID] = true
		parts = append([]string{parent.Name}, parts...)
		location = *parent
	}
	return strings.Join(parts, " / ")
}

const timeFormat = "2006-01-02T15:04:05.999999999Z07:00"
