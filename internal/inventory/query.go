package inventory

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

const defaultPageSize = 25

type InventoryQuery struct {
	Search           string
	BookID           string
	Status           string
	PossessionStatus string
	LocationID       string
	Page             int
	PageSize         int
}

type RecordPage struct {
	Records    []Record
	Page       int
	PageSize   int
	TotalItems int
	TotalPages int
}

type DashboardStats struct {
	OnHand          int
	ReceivedToday   int
	ReceivedWeek    int
	DisposedToday   int
	DisposedWeek    int
	NeedsReview     int
	UnknownLocation int
	AwayFromStorage int
	Missing         int
}

type ManagedValues struct {
	Manufacturers []string
	Importers     []string
	Models        []string
	Calibers      []string
	FirearmTypes  []string
}

type ManagedValue struct {
	Kind  string
	Value string
}

type ManagedValuesPage struct {
	Values     []ManagedValue
	Page       int
	PageSize   int
	TotalItems int
	TotalPages int
}

func (service *Service) SearchRecords(ctx context.Context, input InventoryQuery) (RecordPage, error) {
	canViewLocations := service.role.CanViewLocations()
	if !canViewLocations && (strings.TrimSpace(input.PossessionStatus) != "" || strings.TrimSpace(input.LocationID) != "") {
		return RecordPage{}, ErrForbidden
	}
	query, err := normalizeInventoryQuery(input)
	if err != nil {
		return RecordPage{}, err
	}
	where, filterArgs := inventoryWhere(query, canViewLocations, service.store.OrganizationID())
	args := append(filterArgs, query.PageSize, (query.Page-1)*query.PageSize)
	var total int
	if err := service.store.DB().QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM firearm_records records
		JOIN firearm_record_versions versions
		  ON versions.organization_id = records.organization_id AND versions.firearm_id = records.id AND versions.version = records.current_version
		JOIN contacts acquisition_contacts
		  ON acquisition_contacts.organization_id = versions.organization_id AND acquisition_contacts.id = versions.acquisition_contact_id
		LEFT JOIN contacts disposition_contacts
		  ON disposition_contacts.organization_id = versions.organization_id AND disposition_contacts.id = versions.disposition_contact_id
		JOIN firearm_possession_states possession
		  ON possession.organization_id = records.organization_id AND possession.firearm_id = records.id
		LEFT JOIN storage_locations current_location
		  ON current_location.organization_id = possession.organization_id AND current_location.id = possession.current_location_id
		LEFT JOIN contacts current_custodian
		  ON current_custodian.organization_id = possession.organization_id AND current_custodian.id = possession.current_custodian_contact_id
	`+where, filterArgs...).Scan(&total); err != nil {
		return RecordPage{}, fmt.Errorf("count inventory records: %w", err)
	}
	rows, err := service.store.DB().QueryContext(ctx, recordSelect+where+`
		ORDER BY books.display_name COLLATE utf8mb4_unicode_ci, records.record_number DESC, records.id
		LIMIT ? OFFSET ?
	`, args...)
	if err != nil {
		return RecordPage{}, fmt.Errorf("search inventory records: %w", err)
	}
	defer rows.Close()
	records := make([]Record, 0, query.PageSize)
	for rows.Next() {
		var record Record
		var supersedesVersion int64
		var createdByUserID string
		if err := scanRecord(rows, &record, &supersedesVersion, &createdByUserID); err != nil {
			return RecordPage{}, fmt.Errorf("scan inventory record: %w", err)
		}
		service.redactPossessionRecord(&record)
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return RecordPage{}, fmt.Errorf("iterate inventory records: %w", err)
	}
	totalPages := int(math.Ceil(float64(total) / float64(query.PageSize)))
	return RecordPage{Records: records, Page: query.Page, PageSize: query.PageSize, TotalItems: total, TotalPages: totalPages}, nil
}

func (service *Service) DashboardStats(ctx context.Context) (DashboardStats, error) {
	today := service.now().UTC().Format("2006-01-02")
	weekStart := service.now().UTC().AddDate(0, 0, -6).Format("2006-01-02")
	warningDate := service.now().UTC().AddDate(0, 0, 60).Format("2006-01-02")
	var stats DashboardStats
	err := service.store.DB().QueryRowContext(ctx, `
		SELECT
			COALESCE(SUM(CASE WHEN records.status = 'on_hand' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN versions.acquisition_date = ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN versions.acquisition_date BETWEEN ? AND ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN versions.disposition_date = ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN versions.disposition_date BETWEEN ? AND ? THEN 1 ELSE 0 END), 0),
			(SELECT COUNT(*) FROM licenses
			 WHERE organization_id = ? AND expiration_date IS NOT NULL AND expiration_date <= ?) +
			(SELECT COUNT(*) FROM contacts
			 WHERE organization_id = ? AND ffl_expiration_date IS NOT NULL AND ffl_expiration_date <= ?),
			COALESCE(SUM(CASE WHEN records.status = 'on_hand' AND possession.status = 'unknown' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN possession.status IN ('in_transit', 'with_gunsmith', 'on_consignment') THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN possession.status IN ('stolen', 'lost') THEN 1 ELSE 0 END), 0)
		FROM firearm_records records
		JOIN firearm_record_versions versions
		  ON versions.organization_id = records.organization_id AND versions.firearm_id = records.id AND versions.version = records.current_version
		JOIN firearm_possession_states possession
		  ON possession.organization_id = records.organization_id AND possession.firearm_id = records.id
		WHERE records.organization_id = ?
	`, today, weekStart, today, today, weekStart, today,
		service.store.OrganizationID(), warningDate, service.store.OrganizationID(), warningDate,
		service.store.OrganizationID()).Scan(
		&stats.OnHand, &stats.ReceivedToday, &stats.ReceivedWeek,
		&stats.DisposedToday, &stats.DisposedWeek, &stats.NeedsReview,
		&stats.UnknownLocation, &stats.AwayFromStorage, &stats.Missing,
	)
	if err != nil {
		return DashboardStats{}, fmt.Errorf("load dashboard stats: %w", err)
	}
	if !service.role.CanViewLocations() {
		stats.UnknownLocation = 0
		stats.AwayFromStorage = 0
		stats.Missing = 0
	}
	return stats, nil
}

func (service *Service) ListManagedValues(ctx context.Context) (ManagedValues, error) {
	rows, err := service.store.DB().QueryContext(ctx, `
		SELECT kind, value FROM managed_list_values
		WHERE organization_id = ? AND active = 1
		ORDER BY kind, value COLLATE utf8mb4_unicode_ci
	`, service.store.OrganizationID())
	if err != nil {
		return ManagedValues{}, fmt.Errorf("list managed values: %w", err)
	}
	defer rows.Close()
	var values ManagedValues
	for rows.Next() {
		var kind, value string
		if err := rows.Scan(&kind, &value); err != nil {
			return ManagedValues{}, fmt.Errorf("scan managed value: %w", err)
		}
		switch kind {
		case "manufacturer":
			values.Manufacturers = append(values.Manufacturers, value)
		case "importer":
			values.Importers = append(values.Importers, value)
		case "model":
			values.Models = append(values.Models, value)
		case "caliber":
			values.Calibers = append(values.Calibers, value)
		case "firearm_type":
			values.FirearmTypes = append(values.FirearmTypes, value)
		}
	}
	if err := rows.Err(); err != nil {
		return ManagedValues{}, fmt.Errorf("iterate managed values: %w", err)
	}
	return values, nil
}

// ListManagedValuesPage provides a bounded, stable page for remote clients.
func (service *Service) ListManagedValuesPage(ctx context.Context, page, pageSize int) (ManagedValuesPage, error) {
	if page == 0 {
		page = 1
	}
	if page < 1 {
		return ManagedValuesPage{}, errors.New("managed-value page must be at least one")
	}
	if pageSize == 0 {
		pageSize = defaultPageSize
	}
	if pageSize < 1 || pageSize > 100 {
		return ManagedValuesPage{}, errors.New("managed-value page size must be between 1 and 100")
	}
	var total int
	if err := service.store.DB().QueryRowContext(ctx, `
		SELECT COUNT(*) FROM managed_list_values
		WHERE organization_id = ? AND active = 1
	`, service.store.OrganizationID()).Scan(&total); err != nil {
		return ManagedValuesPage{}, fmt.Errorf("count managed values: %w", err)
	}
	rows, err := service.store.DB().QueryContext(ctx, `
		SELECT kind, value FROM managed_list_values
		WHERE organization_id = ? AND active = 1
		ORDER BY kind, value COLLATE utf8mb4_unicode_ci
		LIMIT ? OFFSET ?
	`, service.store.OrganizationID(), pageSize, (page-1)*pageSize)
	if err != nil {
		return ManagedValuesPage{}, fmt.Errorf("list bounded managed values: %w", err)
	}
	defer rows.Close()
	values := make([]ManagedValue, 0, pageSize)
	for rows.Next() {
		var value ManagedValue
		if err := rows.Scan(&value.Kind, &value.Value); err != nil {
			return ManagedValuesPage{}, fmt.Errorf("scan bounded managed value: %w", err)
		}
		values = append(values, value)
	}
	if err := rows.Err(); err != nil {
		return ManagedValuesPage{}, fmt.Errorf("iterate bounded managed values: %w", err)
	}
	totalPages := int(math.Ceil(float64(total) / float64(pageSize)))
	return ManagedValuesPage{Values: values, Page: page, PageSize: pageSize, TotalItems: total, TotalPages: totalPages}, nil
}

func normalizeInventoryQuery(input InventoryQuery) (InventoryQuery, error) {
	input.Search = strings.TrimSpace(input.Search)
	if len(input.Search) > 120 {
		return InventoryQuery{}, errors.New("inventory search must not exceed 120 characters")
	}
	if input.BookID != "" {
		bookID, err := canonicalUUID(input.BookID, "bound book ID")
		if err != nil {
			return InventoryQuery{}, err
		}
		input.BookID = bookID
	}
	if input.LocationID != "" {
		locationID, err := canonicalUUID(input.LocationID, "storage location ID")
		if err != nil {
			return InventoryQuery{}, err
		}
		input.LocationID = locationID
	}
	if input.Status == "" {
		input.Status = "on_hand"
	}
	if input.Status != "on_hand" && input.Status != "disposed" && input.Status != "all" {
		return InventoryQuery{}, errors.New("inventory status filter is invalid")
	}
	if input.PossessionStatus != "" && input.PossessionStatus != "all" && !validPossessionStatus(PossessionStatus(input.PossessionStatus)) {
		return InventoryQuery{}, errors.New("possession status filter is invalid")
	}
	if input.Page < 1 {
		input.Page = 1
	}
	if input.PageSize < 1 {
		input.PageSize = defaultPageSize
	}
	if input.PageSize > 100 {
		input.PageSize = 100
	}
	return input, nil
}

func inventoryWhere(input InventoryQuery, includeCustody bool, organizationID string) (string, []any) {
	clauses := []string{"records.organization_id = ?", "versions.version = records.current_version"}
	args := make([]any, 0, 9)
	args = append(args, organizationID)
	if input.Status != "all" {
		clauses = append(clauses, "records.status = ?")
		args = append(args, input.Status)
	}
	if input.BookID != "" {
		clauses = append(clauses, "records.book_id = ?")
		args = append(args, input.BookID)
	}
	if includeCustody && input.PossessionStatus != "" && input.PossessionStatus != "all" {
		clauses = append(clauses, "possession.status = ?")
		args = append(args, input.PossessionStatus)
	}
	if includeCustody && input.LocationID != "" {
		clauses = append(clauses, "possession.current_location_id = ?")
		args = append(args, input.LocationID)
	}
	if input.Search != "" {
		term := "%" + escapeLike(input.Search) + "%"
		searchClause := `(
			versions.serial_number COLLATE utf8mb4_unicode_ci LIKE ? ESCAPE '!' OR versions.manufacturer COLLATE utf8mb4_unicode_ci LIKE ? ESCAPE '!' OR
			versions.importer COLLATE utf8mb4_unicode_ci LIKE ? ESCAPE '!' OR versions.model COLLATE utf8mb4_unicode_ci LIKE ? ESCAPE '!' OR
			versions.caliber COLLATE utf8mb4_unicode_ci LIKE ? ESCAPE '!' OR versions.firearm_type COLLATE utf8mb4_unicode_ci LIKE ? ESCAPE '!' OR
			acquisition_contacts.display_name COLLATE utf8mb4_unicode_ci LIKE ? ESCAPE '!' OR disposition_contacts.display_name COLLATE utf8mb4_unicode_ci LIKE ? ESCAPE '!'`
		searchFields := 8
		if includeCustody {
			searchClause += ` OR current_location.name COLLATE utf8mb4_unicode_ci LIKE ? ESCAPE '!' OR current_custodian.display_name COLLATE utf8mb4_unicode_ci LIKE ? ESCAPE '!'`
			searchFields = 10
		}
		clauses = append(clauses, searchClause+")")
		for range searchFields {
			args = append(args, term)
		}
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

func escapeLike(value string) string {
	value = strings.ReplaceAll(value, `!`, `!!`)
	value = strings.ReplaceAll(value, `%`, `!%`)
	return strings.ReplaceAll(value, `_`, `!_`)
}

func dateBefore(left, right string) bool {
	leftDate, leftErr := time.Parse("2006-01-02", left)
	rightDate, rightErr := time.Parse("2006-01-02", right)
	return leftErr == nil && rightErr == nil && leftDate.Before(rightDate)
}
