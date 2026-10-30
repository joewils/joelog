package inventory

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

var (
	ErrPossessionNotFound = errors.New("firearm possession state not found")
	ErrInvalidTransition  = errors.New("invalid possession transition")
	ErrInventoryConflict  = errors.New("inventory changed; reload and try again")
)

type PossessionStatus string

const (
	PossessionUnknown       PossessionStatus = "unknown"
	PossessionStored        PossessionStatus = "stored"
	PossessionInTransit     PossessionStatus = "in_transit"
	PossessionWithGunsmith  PossessionStatus = "with_gunsmith"
	PossessionOnConsignment PossessionStatus = "on_consignment"
	PossessionStolen        PossessionStatus = "stolen"
	PossessionLost          PossessionStatus = "lost"
	PossessionDestroyed     PossessionStatus = "destroyed"
	PossessionDisposed      PossessionStatus = "disposed"
)

type PossessionEventType string

const (
	PossessionInitialized       PossessionEventType = "initialized"
	PossessionLocationChanged   PossessionEventType = "location_changed"
	PossessionDeparted          PossessionEventType = "departed"
	PossessionTemporaryTransfer PossessionEventType = "temporary_transfer"
	PossessionReturned          PossessionEventType = "returned"
	PossessionLossReported      PossessionEventType = "loss_reported"
	PossessionRecovered         PossessionEventType = "recovered"
	PossessionDestroyedEvent    PossessionEventType = "destroyed"
	PossessionDispositionLinked PossessionEventType = "disposition_linked"
	PossessionCorrection        PossessionEventType = "correction"
)

type PossessionState struct {
	FirearmID          string
	RegulatoryStatus   string
	Status             PossessionStatus
	LocationID         string
	LocationPath       string
	CustodianContactID string
	CustodianName      string
	LastEventID        string
	EffectiveAt        string
	Version            int64
	UpdatedAt          string
}

type PossessionEvent struct {
	ID                   string
	FirearmID            string
	EventType            PossessionEventType
	FromStatus           PossessionStatus
	ToStatus             PossessionStatus
	FromLocationID       string
	ToLocationID         string
	FromLocationPath     string
	ToLocationPath       string
	CustodianContactID   string
	PartyName            string
	PartyAddressLine1    string
	PartyAddressLine2    string
	PartyCity            string
	PartyStateCode       string
	PartyPostalCode      string
	PartyCountryCode     string
	PartyFFLNumber       string
	EffectiveAt          string
	RecordedAt           string
	PerformedByUserID    string
	Notes                string
	CorrectsEventID      string
	FromLocationSnapshot string
	ToLocationSnapshot   string
	ContentSHA256        []byte
}

type ChangePossessionInput struct {
	RecordID           string           `json:"record_id"`
	ExpectedVersion    int64            `json:"expected_version"`
	Status             PossessionStatus `json:"status"`
	LocationID         string           `json:"location_id,omitempty"`
	CustodianContactID string           `json:"custodian_contact_id,omitempty"`
	EffectiveAt        time.Time        `json:"effective_at"`
	Notes              string           `json:"notes,omitempty"`
}

type CorrectPossessionInput struct {
	ChangePossessionInput
	CorrectsEventID string `json:"corrects_event_id"`
}

func (service *Service) CurrentPossession(ctx context.Context, recordID string) (PossessionState, error) {
	if !service.role.CanViewLocations() {
		return PossessionState{}, ErrForbidden
	}
	recordID, err := canonicalUUID(recordID, "firearm record ID")
	if err != nil {
		return PossessionState{}, err
	}
	return loadPossessionState(ctx, platformdb.Executor(ctx, service.store.DB()), service.store.OrganizationID(), recordID)
}

func (service *Service) PossessionHistory(ctx context.Context, recordID string, pages ...platformdb.Page) ([]PossessionEvent, error) {
	if !service.role.CanViewLocations() {
		return nil, ErrForbidden
	}
	recordID, err := canonicalUUID(recordID, "firearm record ID")
	if err != nil {
		return nil, err
	}
	query, err := platformdb.PageQuery(possessionEventSelect+`
		WHERE events.organization_id = ? AND events.firearm_id = ?
		ORDER BY events.effective_at DESC, events.recorded_at DESC, events.id DESC
	`, pages...)
	if err != nil {
		return nil, err
	}
	rows, err := service.store.DB().QueryContext(ctx, query, service.store.OrganizationID(), recordID)
	if err != nil {
		return nil, fmt.Errorf("query possession history: %w", err)
	}
	defer rows.Close()
	events := make([]PossessionEvent, 0)
	for rows.Next() {
		var event PossessionEvent
		if err := scanPossessionEvent(rows, &event); err != nil {
			return nil, fmt.Errorf("scan possession event: %w", err)
		}
		populateEventPaths(&event)
		if !service.role.CanManageLocations() {
			event.PartyAddressLine1 = ""
			event.PartyAddressLine2 = ""
			event.PartyCity = ""
			event.PartyStateCode = ""
			event.PartyPostalCode = ""
			event.PartyCountryCode = ""
			event.PartyFFLNumber = ""
			event.FromLocationSnapshot = ""
			event.ToLocationSnapshot = ""
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate possession history: %w", err)
	}
	if len(events) == 0 {
		return nil, ErrPossessionNotFound
	}
	return events, nil
}

func (service *Service) ChangePossession(ctx context.Context, input ChangePossessionInput) (PossessionState, error) {
	if !service.role.CanMoveInventory() {
		return PossessionState{}, ErrForbidden
	}
	return service.applyPossessionChange(ctx, input, "")
}

func (service *Service) CorrectPossession(ctx context.Context, input CorrectPossessionInput) (PossessionState, error) {
	if !service.role.CanReportPossessionIncident() {
		return PossessionState{}, ErrForbidden
	}
	correctsEventID, err := canonicalUUID(input.CorrectsEventID, "corrected possession event ID")
	if err != nil {
		return PossessionState{}, err
	}
	if noteLength := len(strings.TrimSpace(input.Notes)); noteLength < 3 || noteLength > 1000 {
		return PossessionState{}, errors.New("possession correction note must be between 3 and 1000 characters")
	}
	input.CorrectsEventID = correctsEventID
	return service.applyPossessionChange(ctx, input.ChangePossessionInput, input.CorrectsEventID)
}

func (service *Service) VerifyPossessionProjection(ctx context.Context) (int, error) {
	if !service.role.CanManageLocations() {
		return 0, ErrForbidden
	}
	rows, err := service.store.DB().QueryContext(ctx, possessionEventSelect+`
		WHERE events.organization_id = ?
		ORDER BY events.recorded_at, events.id
	`, service.store.OrganizationID())
	if err != nil {
		return 0, fmt.Errorf("read possession events for verification: %w", err)
	}
	for rows.Next() {
		var event PossessionEvent
		if err := scanPossessionEvent(rows, &event); err != nil {
			rows.Close()
			return 0, fmt.Errorf("scan possession event for verification: %w", err)
		}
		var content []byte
		if event.PerformedByUserID == "" {
			content, err = json.Marshal(migrationEventHashContent(event))
		} else {
			content, err = json.Marshal(eventHashContent(event))
		}
		if err != nil {
			rows.Close()
			return 0, fmt.Errorf("encode possession event for verification: %w", err)
		}
		expected := sha256.Sum256(content)
		if !equalDigest(event.ContentSHA256, expected[:]) {
			rows.Close()
			return 0, fmt.Errorf("possession event hash mismatch at event %s", event.ID)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, fmt.Errorf("iterate possession events for verification: %w", err)
	}
	rows.Close()

	var missing int
	if err := service.store.DB().QueryRowContext(ctx, `
		SELECT COUNT(*) FROM firearm_records records
		LEFT JOIN firearm_possession_states states
		  ON states.organization_id = records.organization_id AND states.firearm_id = records.id
		WHERE records.organization_id = ? AND states.firearm_id IS NULL
	`, service.store.OrganizationID()).Scan(&missing); err != nil {
		return 0, fmt.Errorf("count missing possession projections: %w", err)
	}
	if missing != 0 {
		return 0, fmt.Errorf("%d firearms are missing possession projections", missing)
	}
	rows, err = service.store.DB().QueryContext(ctx, `
		SELECT states.firearm_id, states.status, COALESCE(states.current_location_id, ''),
		       COALESCE(states.current_custodian_contact_id, ''), states.last_event_id, states.version,
		       events.to_status, COALESCE(events.to_location_id, ''), COALESCE(events.custodian_contact_id, ''),
		       (SELECT COUNT(*) FROM firearm_possession_events counted
		        WHERE counted.organization_id = states.organization_id AND counted.firearm_id = states.firearm_id),
		       (SELECT latest.id FROM firearm_possession_events latest
		        WHERE latest.organization_id = states.organization_id AND latest.firearm_id = states.firearm_id
		        ORDER BY latest.recorded_at DESC, latest.id DESC LIMIT 1)
		FROM firearm_possession_states states
		JOIN firearm_possession_events events
		  ON events.organization_id = states.organization_id AND events.id = states.last_event_id
		WHERE states.organization_id = ?
	`, service.store.OrganizationID())
	if err != nil {
		return 0, fmt.Errorf("read possession projections: %w", err)
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var firearmID, stateStatus, stateLocationID, stateCustodianID, lastEventID string
		var eventStatus, eventLocationID, eventCustodianID, latestEventID string
		var version, eventCount int64
		if err := rows.Scan(
			&firearmID, &stateStatus, &stateLocationID, &stateCustodianID, &lastEventID, &version,
			&eventStatus, &eventLocationID, &eventCustodianID, &eventCount, &latestEventID,
		); err != nil {
			return count, fmt.Errorf("scan possession projection: %w", err)
		}
		expectedCustodianID := ""
		if eventStatus == string(PossessionWithGunsmith) || eventStatus == string(PossessionOnConsignment) {
			expectedCustodianID = eventCustodianID
		}
		if stateStatus != eventStatus || stateLocationID != eventLocationID || stateCustodianID != expectedCustodianID || lastEventID != latestEventID || version != eventCount {
			return count, fmt.Errorf("possession projection mismatch for firearm %s", firearmID)
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return count, fmt.Errorf("iterate possession projections: %w", err)
	}
	return count, nil
}

func migrationEventHashContent(event PossessionEvent) any {
	return struct {
		ID                string              `json:"id"`
		FirearmID         string              `json:"firearm_id"`
		EventType         PossessionEventType `json:"event_type"`
		FromStatus        any                 `json:"from_status"`
		ToStatus          PossessionStatus    `json:"to_status"`
		EffectiveAt       string              `json:"effective_at"`
		RecordedAt        string              `json:"recorded_at"`
		PerformedByUserID any                 `json:"performed_by_user_id"`
	}{event.ID, event.FirearmID, event.EventType, nil, event.ToStatus, event.EffectiveAt, event.RecordedAt, nil}
}

func (service *Service) applyPossessionChange(ctx context.Context, input ChangePossessionInput, correctsEventID string) (PossessionState, error) {
	normalized, err := service.normalizePossessionChange(input, correctsEventID != "")
	if err != nil {
		return PossessionState{}, err
	}
	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.store.DB(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return PossessionState{}, fmt.Errorf("begin possession change: %w", err)
	}
	defer rollback()
	if err := lockPossessionState(ctx, tx, service.store.OrganizationID(), normalized.RecordID); err != nil {
		return PossessionState{}, err
	}
	current, err := loadPossessionState(ctx, tx, service.store.OrganizationID(), normalized.RecordID)
	if err != nil {
		return PossessionState{}, err
	}
	if current.Version != normalized.ExpectedVersion {
		return PossessionState{}, ErrInventoryConflict
	}
	if current.RegulatoryStatus == "disposed" || current.Status == PossessionDisposed {
		return PossessionState{}, ErrAlreadyDisposed
	}
	if correctsEventID != "" {
		if exists, err := rowExists(ctx, tx, `SELECT 1 FROM firearm_possession_events WHERE organization_id = ? AND id = ? AND firearm_id = ?`, service.store.OrganizationID(), correctsEventID, normalized.RecordID); err != nil {
			return PossessionState{}, err
		} else if !exists {
			return PossessionState{}, ErrPossessionNotFound
		}
	} else if !allowedPossessionTransition(current.Status, normalized.Status) {
		return PossessionState{}, ErrInvalidTransition
	}
	if (normalized.Status == PossessionStolen || normalized.Status == PossessionLost || normalized.Status == PossessionDestroyed) && !service.role.CanReportPossessionIncident() {
		return PossessionState{}, ErrForbidden
	}
	if normalized.EffectiveAt.Before(parseStoredTime(current.EffectiveAt)) {
		return PossessionState{}, errors.New("possession effective time cannot precede the current state")
	}

	var fromLocation, toLocation StorageLocation
	if current.LocationID != "" {
		fromLocation, err = loadLocation(ctx, tx, service.store.OrganizationID(), current.LocationID, false)
		if err != nil {
			return PossessionState{}, err
		}
	}
	if normalized.LocationID != "" {
		toLocation, err = loadLocation(ctx, tx, service.store.OrganizationID(), normalized.LocationID, true)
		if err != nil {
			return PossessionState{}, err
		}
	}
	var custodian Contact
	if normalized.CustodianContactID != "" {
		custodian, err = loadContact(ctx, tx, service.store.OrganizationID(), normalized.CustodianContactID)
		if err != nil {
			return PossessionState{}, err
		}
	}
	if current.Status == normalized.Status && current.LocationID == normalized.LocationID && current.CustodianContactID == normalized.CustodianContactID && strings.TrimSpace(normalized.Notes) == "" {
		return PossessionState{}, errors.New("possession change must alter the current state or include a note")
	}

	eventType := possessionEventType(current.Status, normalized.Status)
	if correctsEventID != "" {
		eventType = PossessionCorrection
	}
	event, err := service.newPossessionEvent(possessionEventInput{
		FirearmID: normalized.RecordID, EventType: eventType,
		FromStatus: current.Status, ToStatus: normalized.Status,
		FromLocation: fromLocation, ToLocation: toLocation, Custodian: custodian,
		EffectiveAt: normalized.EffectiveAt, Notes: normalized.Notes, CorrectsEventID: correctsEventID,
	})
	if err != nil {
		return PossessionState{}, err
	}
	if err := insertPossessionEvent(ctx, tx, service.store.OrganizationID(), event); err != nil {
		return PossessionState{}, err
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE firearm_possession_states
		SET status = ?, current_location_id = NULLIF(?, ''), current_custodian_contact_id = NULLIF(?, ''),
		    last_event_id = ?, effective_at = ?, version = version + 1, updated_at = ?
		WHERE organization_id = ? AND firearm_id = ? AND version = ?
	`, normalized.Status, normalized.LocationID, normalized.CustodianContactID, event.ID,
		event.EffectiveAt, event.RecordedAt, service.store.OrganizationID(), normalized.RecordID, normalized.ExpectedVersion)
	if err != nil {
		return PossessionState{}, fmt.Errorf("advance possession state: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return PossessionState{}, ErrInventoryConflict
	}
	if err := service.appendAudit(ctx, tx, "firearm.possession_changed", "firearm", normalized.RecordID, map[string]any{
		"event_id": event.ID, "event_sha256": hex.EncodeToString(event.ContentSHA256),
		"event_type": event.EventType, "from_status": event.FromStatus, "to_status": event.ToStatus,
		"from_location_id": event.FromLocationID, "to_location_id": event.ToLocationID,
		"custodian_contact_id": event.CustodianContactID,
	}); err != nil {
		return PossessionState{}, err
	}
	if err := commit(); err != nil {
		return PossessionState{}, fmt.Errorf("commit possession change: %w", err)
	}
	return service.CurrentPossession(ctx, normalized.RecordID)
}

func (service *Service) initializePossession(ctx context.Context, tx *sql.Tx, recordID, locationID string) (PossessionEvent, error) {
	status := PossessionUnknown
	var location StorageLocation
	var err error
	if locationID != "" {
		location, err = loadLocation(ctx, tx, service.store.OrganizationID(), locationID, true)
		if err != nil {
			return PossessionEvent{}, err
		}
		status = PossessionStored
	}
	event, err := service.newPossessionEvent(possessionEventInput{
		FirearmID: recordID, EventType: PossessionInitialized, ToStatus: status,
		ToLocation: location, EffectiveAt: service.now(),
	})
	if err != nil {
		return PossessionEvent{}, err
	}
	if err := insertPossessionEvent(ctx, tx, service.store.OrganizationID(), event); err != nil {
		return PossessionEvent{}, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO firearm_possession_states (
			organization_id, firearm_id, status, current_location_id, last_event_id, effective_at, version, updated_at
		) VALUES (?, ?, ?, NULLIF(?, ''), ?, ?, 1, ?)
	`, service.store.OrganizationID(), recordID, status, locationID, event.ID, event.EffectiveAt, event.RecordedAt); err != nil {
		return PossessionEvent{}, fmt.Errorf("initialize firearm possession state: %w", err)
	}
	return event, nil
}

func (service *Service) linkDispositionPossession(ctx context.Context, tx *sql.Tx, current PossessionState, contactID string) (PossessionEvent, error) {
	var fromLocation StorageLocation
	var err error
	if current.LocationID != "" {
		fromLocation, err = loadLocation(ctx, tx, service.store.OrganizationID(), current.LocationID, false)
		if err != nil {
			return PossessionEvent{}, err
		}
	}
	custodian, err := loadContact(ctx, tx, service.store.OrganizationID(), contactID)
	if err != nil {
		return PossessionEvent{}, err
	}
	event, err := service.newPossessionEvent(possessionEventInput{
		FirearmID: current.FirearmID, EventType: PossessionDispositionLinked,
		FromStatus: current.Status, ToStatus: PossessionDisposed, FromLocation: fromLocation,
		Custodian: custodian, EffectiveAt: service.now(),
	})
	if err != nil {
		return PossessionEvent{}, err
	}
	if err := insertPossessionEvent(ctx, tx, service.store.OrganizationID(), event); err != nil {
		return PossessionEvent{}, err
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE firearm_possession_states
		SET status = 'disposed', current_location_id = NULL, current_custodian_contact_id = NULL,
		    last_event_id = ?, effective_at = ?, version = version + 1, updated_at = ?
		WHERE organization_id = ? AND firearm_id = ? AND version = ?
	`, event.ID, event.EffectiveAt, event.RecordedAt, service.store.OrganizationID(), current.FirearmID, current.Version)
	if err != nil {
		return PossessionEvent{}, fmt.Errorf("link disposition possession state: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return PossessionEvent{}, ErrInventoryConflict
	}
	return event, nil
}

func (service *Service) normalizePossessionChange(input ChangePossessionInput, isCorrection bool) (ChangePossessionInput, error) {
	recordID, err := canonicalUUID(input.RecordID, "firearm record ID")
	if err != nil {
		return ChangePossessionInput{}, err
	}
	input.RecordID = recordID
	if input.ExpectedVersion < 1 {
		return ChangePossessionInput{}, errors.New("expected possession version must be positive")
	}
	if !validPossessionStatus(input.Status) || input.Status == PossessionDisposed || input.Status == PossessionUnknown && !isCorrection {
		return ChangePossessionInput{}, errors.New("possession status is invalid for a manual change")
	}
	for name, value := range map[string]*string{"storage location ID": &input.LocationID, "custodian contact ID": &input.CustodianContactID} {
		if *value != "" {
			parsed, err := canonicalUUID(*value, name)
			if err != nil {
				return ChangePossessionInput{}, err
			}
			*value = parsed
		}
	}
	input.Notes = strings.TrimSpace(input.Notes)
	if len(input.Notes) > 1000 {
		return ChangePossessionInput{}, errors.New("possession note must not exceed 1000 characters")
	}
	if input.EffectiveAt.IsZero() {
		input.EffectiveAt = service.now()
	}
	input.EffectiveAt = input.EffectiveAt.UTC()
	switch input.Status {
	case PossessionStored:
		if input.LocationID == "" || input.CustodianContactID != "" {
			return ChangePossessionInput{}, errors.New("stored firearms require a location and no external custodian")
		}
	case PossessionWithGunsmith, PossessionOnConsignment:
		if input.CustodianContactID == "" {
			return ChangePossessionInput{}, errors.New("temporary external custody requires a contact")
		}
	default:
		if input.CustodianContactID != "" {
			return ChangePossessionInput{}, errors.New("this possession status cannot have an external custodian")
		}
		if (input.Status == PossessionStolen || input.Status == PossessionLost) && input.LocationID != "" {
			return ChangePossessionInput{}, errors.New("lost or stolen firearms retain location only in history")
		}
	}
	return input, nil
}

type possessionQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func loadPossessionState(ctx context.Context, queryer possessionQueryer, organizationID, recordID string) (PossessionState, error) {
	var state PossessionState
	err := queryer.QueryRowContext(ctx, `
		SELECT states.firearm_id, records.status, states.status,
		       COALESCE(states.current_location_id, ''), COALESCE(locations.name, ''),
		       COALESCE(states.current_custodian_contact_id, ''), COALESCE(contacts.display_name, ''),
		       states.last_event_id, states.effective_at, states.version, states.updated_at
		FROM firearm_possession_states states
		JOIN firearm_records records
		  ON records.organization_id = states.organization_id AND records.id = states.firearm_id
		LEFT JOIN storage_locations locations
		  ON locations.organization_id = states.organization_id AND locations.id = states.current_location_id
		LEFT JOIN contacts
		  ON contacts.organization_id = states.organization_id AND contacts.id = states.current_custodian_contact_id
		WHERE states.organization_id = ? AND states.firearm_id = ?
	`, organizationID, recordID).Scan(
		&state.FirearmID, &state.RegulatoryStatus, &state.Status,
		&state.LocationID, &state.LocationPath, &state.CustodianContactID, &state.CustodianName,
		&state.LastEventID, &state.EffectiveAt, &state.Version, &state.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return PossessionState{}, ErrPossessionNotFound
	}
	if err != nil {
		return PossessionState{}, fmt.Errorf("load firearm possession state: %w", err)
	}
	if state.LocationID != "" {
		location, err := loadLocation(ctx, queryer, organizationID, state.LocationID, false)
		if err != nil {
			return PossessionState{}, err
		}
		state.LocationPath = location.Path
	}
	return state, nil
}

func loadLocation(ctx context.Context, queryer possessionQueryer, organizationID, locationID string, requireActive bool) (StorageLocation, error) {
	activeClause := ""
	if requireActive {
		activeClause = " AND active = 1"
	}
	var location StorageLocation
	err := queryer.QueryRowContext(ctx, `
		SELECT id, COALESCE(parent_id, ''), name, location_kind,
		       COALESCE(address_line1, ''), COALESCE(address_line2, ''), COALESCE(city, ''),
		       COALESCE(state_code, ''), COALESCE(postal_code, ''), COALESCE(country_code, ''),
		       COALESCE(license_id, ''), COALESCE(contact_id, ''), active, created_at, updated_at
		FROM storage_locations WHERE organization_id = ? AND id = ?`+activeClause, organizationID, locationID).Scan(
		&location.ID, &location.ParentID, &location.Name, &location.Kind,
		&location.AddressLine1, &location.AddressLine2, &location.City, &location.StateCode,
		&location.PostalCode, &location.CountryCode, &location.LicenseID, &location.ContactID,
		&location.Active, &location.CreatedAt, &location.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return StorageLocation{}, ErrLocationNotFound
	}
	if err != nil {
		return StorageLocation{}, fmt.Errorf("load storage location: %w", err)
	}
	parts := []string{location.Name}
	parentID := location.ParentID
	for depth := 1; parentID != "" && depth < 6; depth++ {
		var parentName, nextParentID string
		if err := queryer.QueryRowContext(ctx, `
			SELECT name, COALESCE(parent_id, '')
			FROM storage_locations
			WHERE organization_id = ? AND id = ?
		`, organizationID, parentID).Scan(&parentName, &nextParentID); err != nil {
			return StorageLocation{}, fmt.Errorf("load parent storage location: %w", err)
		}
		parts = append([]string{parentName}, parts...)
		parentID = nextParentID
	}
	location.Path = strings.Join(parts, " / ")
	return location, nil
}

func loadContact(ctx context.Context, queryer possessionQueryer, organizationID, contactID string) (Contact, error) {
	var contact Contact
	err := queryer.QueryRowContext(ctx, `
		SELECT id, contact_type, display_name, COALESCE(ffl_number, ''), COALESCE(ffl_expiration_date, ''),
		       address_line1, COALESCE(address_line2, ''), city, state_code, postal_code, country_code, created_at
		FROM contacts WHERE organization_id = ? AND id = ?
	`, organizationID, contactID).Scan(
		&contact.ID, &contact.ContactType, &contact.DisplayName, &contact.FFLNumber,
		&contact.FFLExpirationDate, &contact.AddressLine1, &contact.AddressLine2,
		&contact.City, &contact.StateCode, &contact.PostalCode, &contact.CountryCode, &contact.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Contact{}, ErrContactNotFound
	}
	if err != nil {
		return Contact{}, fmt.Errorf("load contact: %w", err)
	}
	return contact, nil
}

type possessionEventInput struct {
	FirearmID       string
	EventType       PossessionEventType
	FromStatus      PossessionStatus
	ToStatus        PossessionStatus
	FromLocation    StorageLocation
	ToLocation      StorageLocation
	Custodian       Contact
	EffectiveAt     time.Time
	Notes           string
	CorrectsEventID string
}

func (service *Service) newPossessionEvent(input possessionEventInput) (PossessionEvent, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return PossessionEvent{}, fmt.Errorf("generate possession event ID: %w", err)
	}
	fromSnapshot, err := locationSnapshotJSON(input.FromLocation)
	if err != nil {
		return PossessionEvent{}, err
	}
	toSnapshot, err := locationSnapshotJSON(input.ToLocation)
	if err != nil {
		return PossessionEvent{}, err
	}
	event := PossessionEvent{
		ID: id.String(), FirearmID: input.FirearmID, EventType: input.EventType,
		FromStatus: input.FromStatus, ToStatus: input.ToStatus,
		FromLocationID: input.FromLocation.ID, ToLocationID: input.ToLocation.ID,
		CustodianContactID: input.Custodian.ID, EffectiveAt: input.EffectiveAt.UTC().Format(time.RFC3339Nano),
		RecordedAt: service.now().UTC().Format(time.RFC3339Nano), PerformedByUserID: service.actorID,
		Notes: strings.TrimSpace(input.Notes), CorrectsEventID: input.CorrectsEventID,
		FromLocationSnapshot: fromSnapshot, ToLocationSnapshot: toSnapshot,
		PartyName: input.Custodian.DisplayName, PartyAddressLine1: input.Custodian.AddressLine1,
		PartyAddressLine2: input.Custodian.AddressLine2, PartyCity: input.Custodian.City,
		PartyStateCode: input.Custodian.StateCode, PartyPostalCode: input.Custodian.PostalCode,
		PartyCountryCode: input.Custodian.CountryCode, PartyFFLNumber: input.Custodian.FFLNumber,
	}
	content, err := json.Marshal(eventHashContent(event))
	if err != nil {
		return PossessionEvent{}, fmt.Errorf("encode possession event hash content: %w", err)
	}
	digest := sha256.Sum256(content)
	event.ContentSHA256 = digest[:]
	return event, nil
}

func insertPossessionEvent(ctx context.Context, tx *sql.Tx, organizationID string, event PossessionEvent) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO firearm_possession_events (
			organization_id, id, firearm_id, event_type, from_status, to_status, from_location_id, to_location_id,
			custodian_contact_id, effective_at, recorded_at, performed_by_user_id, notes, corrects_event_id,
			party_name, party_address_line1, party_address_line2, party_city, party_state_code,
			party_postal_code, party_country_code, party_ffl_number,
			from_location_snapshot, to_location_snapshot, content_sha256
		) VALUES (?, ?, ?, ?, NULLIF(?, ''), ?, NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), ?, ?, ?, NULLIF(?, ''), NULLIF(?, ''),
		          NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), ?, ?, ?)
	`, organizationID, event.ID, event.FirearmID, event.EventType, event.FromStatus, event.ToStatus,
		event.FromLocationID, event.ToLocationID, event.CustodianContactID,
		event.EffectiveAt, event.RecordedAt, event.PerformedByUserID, event.Notes, event.CorrectsEventID,
		event.PartyName, event.PartyAddressLine1, event.PartyAddressLine2, event.PartyCity,
		event.PartyStateCode, event.PartyPostalCode, event.PartyCountryCode, event.PartyFFLNumber,
		event.FromLocationSnapshot, event.ToLocationSnapshot, event.ContentSHA256)
	if err != nil {
		return fmt.Errorf("append firearm possession event: %w", err)
	}
	return nil
}

func eventHashContent(event PossessionEvent) any {
	return struct {
		ID, FirearmID, EventType, FromStatus, ToStatus                     string
		FromLocationID, ToLocationID, CustodianContactID                   string
		EffectiveAt, RecordedAt, PerformedByUserID, Notes, CorrectsEventID string
		PartyName, PartyAddressLine1, PartyAddressLine2, PartyCity         string
		PartyStateCode, PartyPostalCode, PartyCountryCode, PartyFFLNumber  string
		FromLocationSnapshot, ToLocationSnapshot                           string
	}{
		event.ID, event.FirearmID, string(event.EventType), string(event.FromStatus), string(event.ToStatus),
		event.FromLocationID, event.ToLocationID, event.CustodianContactID,
		event.EffectiveAt, event.RecordedAt, event.PerformedByUserID, event.Notes, event.CorrectsEventID,
		event.PartyName, event.PartyAddressLine1, event.PartyAddressLine2, event.PartyCity,
		event.PartyStateCode, event.PartyPostalCode, event.PartyCountryCode, event.PartyFFLNumber,
		event.FromLocationSnapshot, event.ToLocationSnapshot,
	}
}

func locationSnapshotJSON(location StorageLocation) (string, error) {
	if location.ID == "" {
		return "{}", nil
	}
	content, err := json.Marshal(struct {
		ID, Path, Kind, AddressLine1, AddressLine2, City, StateCode, PostalCode, CountryCode string
	}{
		location.ID, location.Path, string(location.Kind), location.AddressLine1, location.AddressLine2,
		location.City, location.StateCode, location.PostalCode, location.CountryCode,
	})
	if err != nil {
		return "", fmt.Errorf("encode location snapshot: %w", err)
	}
	return string(content), nil
}

func populateEventPaths(event *PossessionEvent) {
	var snapshot struct{ Path string }
	if json.Unmarshal([]byte(event.FromLocationSnapshot), &snapshot) == nil {
		event.FromLocationPath = snapshot.Path
	}
	snapshot.Path = ""
	if json.Unmarshal([]byte(event.ToLocationSnapshot), &snapshot) == nil {
		event.ToLocationPath = snapshot.Path
	}
}

func allowedPossessionTransition(from, to PossessionStatus) bool {
	allowed := map[PossessionStatus]map[PossessionStatus]bool{
		PossessionUnknown:       {PossessionStored: true, PossessionInTransit: true, PossessionWithGunsmith: true, PossessionOnConsignment: true, PossessionStolen: true, PossessionLost: true, PossessionDestroyed: true},
		PossessionStored:        {PossessionStored: true, PossessionInTransit: true, PossessionWithGunsmith: true, PossessionOnConsignment: true, PossessionStolen: true, PossessionLost: true, PossessionDestroyed: true},
		PossessionInTransit:     {PossessionStored: true, PossessionWithGunsmith: true, PossessionOnConsignment: true, PossessionStolen: true, PossessionLost: true},
		PossessionWithGunsmith:  {PossessionStored: true, PossessionInTransit: true, PossessionStolen: true, PossessionLost: true},
		PossessionOnConsignment: {PossessionStored: true, PossessionInTransit: true, PossessionStolen: true, PossessionLost: true},
		PossessionStolen:        {PossessionStored: true, PossessionInTransit: true},
		PossessionLost:          {PossessionStored: true, PossessionInTransit: true},
	}
	return allowed[from][to]
}

func validPossessionStatus(status PossessionStatus) bool {
	switch status {
	case PossessionUnknown, PossessionStored, PossessionInTransit, PossessionWithGunsmith,
		PossessionOnConsignment, PossessionStolen, PossessionLost, PossessionDestroyed, PossessionDisposed:
		return true
	default:
		return false
	}
}

func possessionEventType(from, to PossessionStatus) PossessionEventType {
	switch {
	case to == PossessionStolen || to == PossessionLost:
		return PossessionLossReported
	case to == PossessionDestroyed:
		return PossessionDestroyedEvent
	case from == PossessionStolen || from == PossessionLost:
		return PossessionRecovered
	case to == PossessionWithGunsmith || to == PossessionOnConsignment:
		return PossessionTemporaryTransfer
	case (from == PossessionWithGunsmith || from == PossessionOnConsignment) && to == PossessionStored:
		return PossessionReturned
	case to == PossessionInTransit:
		return PossessionDeparted
	default:
		return PossessionLocationChanged
	}
}

func parseStoredTime(value string) time.Time {
	parsed, _ := time.Parse(time.RFC3339Nano, value)
	if parsed.IsZero() {
		parsed, _ = time.Parse("2006-01-02 15:04:05", value)
	}
	return parsed
}

func equalDigest(first, second []byte) bool {
	if len(first) != len(second) {
		return false
	}
	var difference byte
	for index := range first {
		difference |= first[index] ^ second[index]
	}
	return difference == 0
}

const possessionEventSelect = `
	SELECT events.id, events.firearm_id, events.event_type, COALESCE(events.from_status, ''), events.to_status,
	       COALESCE(events.from_location_id, ''), COALESCE(events.to_location_id, ''), COALESCE(events.custodian_contact_id, ''),
	       events.effective_at, events.recorded_at, COALESCE(events.performed_by_user_id, ''), COALESCE(events.notes, ''),
	       COALESCE(events.corrects_event_id, ''), COALESCE(events.party_name, ''), COALESCE(events.party_address_line1, ''),
	       COALESCE(events.party_address_line2, ''), COALESCE(events.party_city, ''), COALESCE(events.party_state_code, ''),
	       COALESCE(events.party_postal_code, ''), COALESCE(events.party_country_code, ''), COALESCE(events.party_ffl_number, ''),
	       events.from_location_snapshot, events.to_location_snapshot, events.content_sha256
	FROM firearm_possession_events events
`

func scanPossessionEvent(scanner recordScanner, event *PossessionEvent) error {
	return scanner.Scan(
		&event.ID, &event.FirearmID, &event.EventType, &event.FromStatus, &event.ToStatus,
		&event.FromLocationID, &event.ToLocationID, &event.CustodianContactID,
		&event.EffectiveAt, &event.RecordedAt, &event.PerformedByUserID, &event.Notes,
		&event.CorrectsEventID, &event.PartyName, &event.PartyAddressLine1, &event.PartyAddressLine2,
		&event.PartyCity, &event.PartyStateCode, &event.PartyPostalCode, &event.PartyCountryCode,
		&event.PartyFFLNumber, &event.FromLocationSnapshot, &event.ToLocationSnapshot, &event.ContentSHA256,
	)
}

func lockPossessionState(ctx context.Context, tx *sql.Tx, organizationID, recordID string) error {
	var storedID string
	err := tx.QueryRowContext(ctx, `
		SELECT firearm_id FROM firearm_possession_states
		WHERE organization_id = ? AND firearm_id = ?
		FOR UPDATE
	`, organizationID, recordID).Scan(&storedID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrPossessionNotFound
	}
	if err != nil {
		return fmt.Errorf("lock firearm possession state: %w", err)
	}
	return nil
}
