package inventory

import (
	"context"
	"fmt"

	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

func (service *Service) LicensePage(ctx context.Context, page platformdb.Page) ([]License, error) {
	query, err := platformdb.PageQuery(`
		SELECT id, display_name, COALESCE(license_number, ''), license_type,
		       COALESCE(expiration_date, ''), COALESCE(premises_address, ''),
		       COALESCE(city, ''), COALESCE(state_code, ''), COALESCE(postal_code, ''), created_at
		FROM licenses WHERE organization_id = ?
		ORDER BY display_name COLLATE utf8mb4_unicode_ci, id`, page)
	if err != nil {
		return nil, err
	}
	rows, err := service.store.DB().QueryContext(ctx, query, service.store.OrganizationID())
	if err != nil {
		return nil, fmt.Errorf("page licenses: %w", err)
	}
	defer rows.Close()
	result := make([]License, 0)
	for rows.Next() {
		var license License
		if err := rows.Scan(&license.ID, &license.DisplayName, &license.LicenseNumber, &license.LicenseType,
			&license.ExpirationDate, &license.PremisesAddress, &license.City, &license.StateCode,
			&license.PostalCode, &license.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan license page: %w", err)
		}
		result = append(result, license)
	}
	return result, rows.Err()
}

func (service *Service) BookPage(ctx context.Context, page platformdb.Page) ([]BoundBook, error) {
	query, err := platformdb.PageQuery(`
		SELECT b.id, b.license_id, b.display_name, b.category, b.status, s.next_record_number, b.created_at
		FROM bound_books b
		JOIN book_sequences s ON s.organization_id = b.organization_id AND s.book_id = b.id
		WHERE b.organization_id = ?
		ORDER BY b.display_name COLLATE utf8mb4_unicode_ci, b.id`, page)
	if err != nil {
		return nil, err
	}
	rows, err := service.store.DB().QueryContext(ctx, query, service.store.OrganizationID())
	if err != nil {
		return nil, fmt.Errorf("page bound books: %w", err)
	}
	defer rows.Close()
	result := make([]BoundBook, 0)
	for rows.Next() {
		var book BoundBook
		if err := rows.Scan(&book.ID, &book.LicenseID, &book.DisplayName, &book.Category,
			&book.Status, &book.NextRecordNumber, &book.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan bound-book page: %w", err)
		}
		result = append(result, book)
	}
	return result, rows.Err()
}

func (service *Service) LocationPage(ctx context.Context, includeInactive bool, page platformdb.Page) ([]StorageLocation, error) {
	if !service.role.CanViewLocations() {
		return nil, ErrForbidden
	}
	filter := " AND locations.active = 1"
	if includeInactive && service.role.CanManageLocations() {
		filter = ""
	}
	query, err := platformdb.PageQuery(`
		WITH RECURSIVE paths (id, path) AS (
			SELECT id, CAST(name AS CHAR(2048)) FROM storage_locations
			WHERE organization_id = ? AND parent_id IS NULL
			UNION ALL
			SELECT child.id, CONCAT(paths.path, ' / ', child.name)
			FROM storage_locations child JOIN paths ON child.parent_id = paths.id
			WHERE child.organization_id = ?
		)
		SELECT locations.id, COALESCE(locations.parent_id, ''), locations.name, locations.location_kind,
		       paths.path, COALESCE(locations.address_line1, ''), COALESCE(locations.address_line2, ''),
		       COALESCE(locations.city, ''), COALESCE(locations.state_code, ''),
		       COALESCE(locations.postal_code, ''), COALESCE(locations.country_code, ''),
		       COALESCE(locations.license_id, ''), COALESCE(locations.contact_id, ''),
		       locations.active, locations.created_at, locations.updated_at
		FROM storage_locations locations JOIN paths ON paths.id = locations.id
		WHERE locations.organization_id = ?`+filter+`
		ORDER BY paths.path COLLATE utf8mb4_unicode_ci, locations.id`, page)
	if err != nil {
		return nil, err
	}
	orgID := service.store.OrganizationID()
	rows, err := service.store.DB().QueryContext(ctx, query, orgID, orgID, orgID)
	if err != nil {
		return nil, fmt.Errorf("page locations: %w", err)
	}
	defer rows.Close()
	result := make([]StorageLocation, 0)
	for rows.Next() {
		var location StorageLocation
		if err := rows.Scan(&location.ID, &location.ParentID, &location.Name, &location.Kind, &location.Path,
			&location.AddressLine1, &location.AddressLine2, &location.City, &location.StateCode,
			&location.PostalCode, &location.CountryCode, &location.LicenseID, &location.ContactID,
			&location.Active, &location.CreatedAt, &location.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan location page: %w", err)
		}
		if !service.role.CanManageLocations() {
			location.AddressLine1, location.AddressLine2, location.City, location.StateCode = "", "", "", ""
			location.PostalCode, location.CountryCode, location.LicenseID, location.ContactID = "", "", "", ""
		}
		result = append(result, location)
	}
	return result, rows.Err()
}
