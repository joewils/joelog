package development

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
	"github.com/joewils/joeffl/internal/platform/database"
)

type inventoryContext struct {
	store     *database.TenantStore
	service   *inventory.Service
	orgID     string
	adminID   string
	books     map[string]inventory.BoundBook
	contacts  map[string]inventory.Contact
	locations map[string]inventory.StorageLocation
	records   map[string]recordRef
	created   int
	total     int
}

type recordRef struct {
	ID                   string
	Serial               string
	Status               string
	Version              int64
	Manufacturer         string
	Importer             string
	Model                string
	Caliber              string
	FirearmType          string
	AcquisitionDate      string
	AcquisitionContactID string
	PurchasePriceCents   *int64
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
	location     string
}

var developmentFirearms = []firearmSeed{
	{serialNumber: "DEV-R-001", manufacturer: "Ruger", model: "10/22 Carbine", caliber: ".22 LR", firearmType: "Rifle", date: "2026-01-03", price: 32900, book: "rifles", location: "shelf"},
	{serialNumber: "DEV-R-002", manufacturer: "Smith & Wesson", model: "M&P15 Sport II", caliber: "5.56 NATO", firearmType: "Rifle", date: "2026-01-17", price: 74900, book: "rifles"},
	{serialNumber: "DEV-R-003", manufacturer: "Henry", model: "Big Boy", caliber: ".357 Magnum", firearmType: "Rifle", date: "2026-02-08", price: 99900, book: "rifles"},
	{serialNumber: "DEV-R-004", manufacturer: "Savage Arms", model: "110 Hunter", caliber: ".308 Winchester", firearmType: "Rifle", date: "2026-02-21", price: 82900, book: "rifles", location: "safe"},
	{serialNumber: "DEV-R-005", manufacturer: "CZ", model: "457 American", caliber: ".22 LR", firearmType: "Rifle", date: "2026-03-14", price: 64900, book: "rifles", location: "shelf"},
	{serialNumber: "DEV-R-006", manufacturer: "Springfield Armory", model: "M1A Standard", caliber: ".308 Winchester", firearmType: "Rifle", date: "2026-04-04", price: 179900, book: "rifles"},
	{serialNumber: "DEV-R-007", manufacturer: "Marlin", model: "1895 Guide Gun", caliber: ".45-70 Government", firearmType: "Rifle", date: "2026-04-25", price: 119900, book: "rifles"},
	{serialNumber: "DEV-P-001", manufacturer: "Glock", model: "19 Gen5", caliber: "9mm", firearmType: "Pistol", date: "2026-05-09", price: 57900, book: "pistols", location: "shelf"},
	{serialNumber: "DEV-P-002", manufacturer: "SIG Sauer", model: "P320 Compact", caliber: "9mm", firearmType: "Pistol", date: "2026-05-23", price: 64900, book: "pistols"},
	{serialNumber: "DEV-P-003", manufacturer: "Smith & Wesson", model: "Model 686", caliber: ".357 Magnum", firearmType: "Revolver", date: "2026-06-06", price: 94900, book: "pistols"},
	{serialNumber: "DEV-P-004", manufacturer: "Ruger", model: "Mark IV Target", caliber: ".22 LR", firearmType: "Pistol", date: "2026-06-20", price: 54900, book: "pistols"},
	{serialNumber: "DEV-P-005", manufacturer: "CZ", model: "75 B", caliber: "9mm", firearmType: "Pistol", date: "2026-07-11", price: 69900, book: "pistols"},
	{serialNumber: "DEV-P-006", manufacturer: "Colt", model: "1911 Government", caliber: ".45 ACP", firearmType: "Pistol", date: "2026-08-01", price: 109900, book: "pistols"},
}

type contactSeed struct {
	key   string
	input inventory.ContactInput
}

var developmentContacts = []contactSeed{
	{key: "source", input: inventory.ContactInput{ContactType: inventory.ContactBusiness, DisplayName: "Development Seed Source", AddressLine1: "100 Test Bench Way", City: "Portland", StateCode: "OR", PostalCode: "97205", CountryCode: "US"}},
	{key: "buyer", input: inventory.ContactInput{ContactType: inventory.ContactPerson, DisplayName: "Jordan Buyer", AddressLine1: "88 Meadow Lane", City: "Bend", StateCode: "OR", PostalCode: "97701", CountryCode: "US"}},
	{key: "dealer", input: inventory.ContactInput{ContactType: inventory.ContactBusiness, DisplayName: "Cascade Firearms LLC", FFLNumber: "9-99-999-99-9A-99999", FFLExpirationDate: "2027-05-31", AddressLine1: "451 Commerce Street", City: "Salem", StateCode: "OR", PostalCode: "97301", CountryCode: "US"}},
	{key: "gunsmith", input: inventory.ContactInput{ContactType: inventory.ContactBusiness, DisplayName: "Precision Gunsmithing", AddressLine1: "12 Workshop Row", City: "Eugene", StateCode: "OR", PostalCode: "97401", CountryCode: "US"}},
	{key: "consignment", input: inventory.ContactInput{ContactType: inventory.ContactBusiness, DisplayName: "Northwest Consignment", AddressLine1: "300 Market Plaza", City: "Portland", StateCode: "OR", PostalCode: "97209", CountryCode: "US"}},
}

type locationSeed struct {
	key    string
	parent string
	input  inventory.LocationInput
}

var developmentLocations = []locationSeed{
	{key: "residence", input: inventory.LocationInput{Name: "Residence", Kind: inventory.LocationPremises, AddressLine1: "742 Evergreen Terrace", City: "Portland", StateCode: "OR", PostalCode: "97205", CountryCode: "US"}},
	{key: "safe", parent: "residence", input: inventory.LocationInput{Name: "Primary Safe", Kind: inventory.LocationContainer}},
	{key: "shelf", parent: "safe", input: inventory.LocationInput{Name: "Top Shelf", Kind: inventory.LocationPosition}},
	{key: "rangebag", input: inventory.LocationInput{Name: "Range Bag", Kind: inventory.LocationMobile}},
	{key: "storage", input: inventory.LocationInput{Name: "Off-site Storage Unit", Kind: inventory.LocationExternal, AddressLine1: "9 Vault Court", City: "Gresham", StateCode: "OR", PostalCode: "97030", CountryCode: "US"}},
}

func buildInventory(ctx context.Context, manager *database.MariaDBManager, organizationID, adminID string) (*inventoryContext, error) {
	store, err := manager.ForOrganization(ctx, organizationID)
	if err != nil {
		return nil, fmt.Errorf("open development organization: %w", err)
	}
	service, err := inventory.NewService(store, adminID, organizations.RoleOwner)
	if err != nil {
		return nil, fmt.Errorf("create development inventory service: %w", err)
	}
	inv := &inventoryContext{
		store: store, service: service, orgID: organizationID, adminID: adminID,
		books: map[string]inventory.BoundBook{}, contacts: map[string]inventory.Contact{},
		locations: map[string]inventory.StorageLocation{}, records: map[string]recordRef{},
	}
	if err := ensureBooks(ctx, inv); err != nil {
		return nil, err
	}
	if err := ensureContacts(ctx, inv); err != nil {
		return nil, err
	}
	if err := ensureLocations(ctx, inv); err != nil {
		return nil, err
	}
	if err := ensureFirearms(ctx, inv); err != nil {
		return nil, err
	}
	if err := loadRecords(ctx, inv); err != nil {
		return nil, err
	}
	return inv, nil
}

func ensureBooks(ctx context.Context, inv *inventoryContext) error {
	licenses, err := inv.service.ListLicenses(ctx)
	if err != nil {
		return fmt.Errorf("list development books: %w", err)
	}
	var license inventory.License
	for _, candidate := range licenses {
		if candidate.DisplayName == "Test Collection" {
			license = candidate
			break
		}
	}
	if license.ID == "" {
		license, err = inv.service.CreateLicense(ctx, inventory.LicenseInput{DisplayName: "Test Collection", LicenseType: inventory.LicensePersonal})
		if err != nil {
			return fmt.Errorf("create development license: %w", err)
		}
	}
	for _, book := range license.Books {
		switch book.DisplayName {
		case "Test Rifles":
			inv.books["rifles"] = book
		case "Test Pistols":
			inv.books["pistols"] = book
		}
	}
	for _, desired := range []struct {
		key      string
		name     string
		category inventory.BookCategory
	}{{"rifles", "Test Rifles", inventory.BookLongGun}, {"pistols", "Test Pistols", inventory.BookHandgun}} {
		if inv.books[desired.key].ID != "" {
			continue
		}
		book, err := inv.service.CreateBook(ctx, inventory.BookInput{LicenseID: license.ID, DisplayName: desired.name, Category: desired.category})
		if err != nil {
			return fmt.Errorf("create development book %s: %w", desired.name, err)
		}
		inv.books[desired.key] = book
	}
	return nil
}

func ensureContacts(ctx context.Context, inv *inventoryContext) error {
	existing, err := inv.service.ListContacts(ctx)
	if err != nil {
		return fmt.Errorf("list development contacts: %w", err)
	}
	byName := make(map[string]inventory.Contact, len(existing))
	for _, contact := range existing {
		byName[contact.DisplayName] = contact
	}
	for _, seed := range developmentContacts {
		if contact, ok := byName[seed.input.DisplayName]; ok {
			inv.contacts[seed.key] = contact
			continue
		}
		contact, err := inv.service.CreateContact(ctx, seed.input)
		if err != nil {
			return fmt.Errorf("create development contact %s: %w", seed.input.DisplayName, err)
		}
		inv.contacts[seed.key] = contact
	}
	return nil
}

func ensureLocations(ctx context.Context, inv *inventoryContext) error {
	existing, err := inv.service.ListLocations(ctx, false)
	if err != nil {
		return fmt.Errorf("list development locations: %w", err)
	}
	byName := make(map[string]inventory.StorageLocation, len(existing))
	for _, location := range existing {
		byName[location.Name] = location
	}
	for _, seed := range developmentLocations {
		if location, ok := byName[seed.input.Name]; ok {
			inv.locations[seed.key] = location
			continue
		}
		input := seed.input
		if seed.parent != "" {
			parent, ok := inv.locations[seed.parent]
			if !ok {
				return fmt.Errorf("development location %s references unknown parent %s", seed.key, seed.parent)
			}
			input.ParentID = parent.ID
		}
		location, err := inv.service.CreateLocation(ctx, input)
		if err != nil {
			return fmt.Errorf("create development location %s: %w", seed.input.Name, err)
		}
		inv.locations[seed.key] = location
	}
	return nil
}

func ensureFirearms(ctx context.Context, inv *inventoryContext) error {
	for _, firearm := range developmentFirearms {
		var exists int
		if err := inv.store.DB().QueryRowContext(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM firearm_record_versions
				WHERE organization_id = ? AND serial_number = ?
			)
		`, inv.orgID, firearm.serialNumber).Scan(&exists); err != nil {
			return fmt.Errorf("check development firearm %s: %w", firearm.serialNumber, err)
		}
		if exists == 1 {
			continue
		}
		price := firearm.price
		input := inventory.AcquisitionInput{
			BookID: inv.books[firearm.book].ID, SerialNumber: firearm.serialNumber,
			Manufacturer: firearm.manufacturer, Model: firearm.model, Caliber: firearm.caliber,
			FirearmType: firearm.firearmType, AcquisitionDate: firearm.date,
			AcquisitionContactID: inv.contacts["source"].ID, PurchasePriceCents: &price,
		}
		if firearm.location != "" {
			input.InitialLocationID = inv.locations[firearm.location].ID
		}
		if _, err := inv.service.Acquire(ctx, input); err != nil {
			return fmt.Errorf("seed development firearm %s: %w", firearm.serialNumber, err)
		}
		inv.created++
	}
	return nil
}

func loadRecords(ctx context.Context, inv *inventoryContext) error {
	rows, err := inv.store.DB().QueryContext(ctx, `
		SELECT records.id, versions.serial_number, records.status, records.current_version,
		       versions.manufacturer, COALESCE(versions.importer, ''), versions.model, versions.caliber,
		       versions.firearm_type, versions.acquisition_date, versions.acquisition_contact_id,
		       versions.purchase_price_cents
		FROM firearm_records records
		JOIN firearm_record_versions versions
		  ON versions.organization_id = records.organization_id
		 AND versions.firearm_id = records.id
		 AND versions.version = records.current_version
		WHERE records.organization_id = ? AND versions.serial_number LIKE 'DEV-%'
	`, inv.orgID)
	if err != nil {
		return fmt.Errorf("load development firearm records: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var ref recordRef
		var price sql.NullInt64
		if err := rows.Scan(&ref.ID, &ref.Serial, &ref.Status, &ref.Version, &ref.Manufacturer, &ref.Importer,
			&ref.Model, &ref.Caliber, &ref.FirearmType, &ref.AcquisitionDate, &ref.AcquisitionContactID, &price); err != nil {
			return fmt.Errorf("scan development firearm record: %w", err)
		}
		if price.Valid {
			value := price.Int64
			ref.PurchasePriceCents = &value
		}
		inv.records[ref.Serial] = ref
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate development firearm records: %w", err)
	}
	inv.total = len(inv.records)
	return nil
}

type possessionScenario struct {
	serial       string
	status       inventory.PossessionStatus
	custodianKey string
	notes        string
}

var possessionScenarios = []possessionScenario{
	{serial: "DEV-R-002", status: inventory.PossessionWithGunsmith, custodianKey: "gunsmith", notes: "Annual service and sight adjustment."},
	{serial: "DEV-P-002", status: inventory.PossessionOnConsignment, custodianKey: "consignment", notes: "Listed for consignment sale."},
	{serial: "DEV-R-003", status: inventory.PossessionInTransit, notes: "In transit to off-site storage."},
	{serial: "DEV-P-004", status: inventory.PossessionLost, notes: "Reported lost pending investigation."},
}

func ensurePossession(ctx context.Context, inv *inventoryContext) (int, error) {
	applied := 0
	for _, scenario := range possessionScenarios {
		record, ok := inv.records[scenario.serial]
		if !ok || record.Status != "on_hand" {
			continue
		}
		current, err := inv.service.CurrentPossession(ctx, record.ID)
		if err != nil {
			return applied, fmt.Errorf("load development possession for %s: %w", scenario.serial, err)
		}
		if current.Status == scenario.status {
			applied++
			continue
		}
		input := inventory.ChangePossessionInput{
			RecordID: record.ID, ExpectedVersion: current.Version, Status: scenario.status,
			EffectiveAt: time.Now().UTC(), Notes: scenario.notes,
		}
		if scenario.custodianKey != "" {
			input.CustodianContactID = inv.contacts[scenario.custodianKey].ID
		}
		if _, err := inv.service.ChangePossession(ctx, input); err != nil {
			return applied, fmt.Errorf("apply development possession for %s: %w", scenario.serial, err)
		}
		applied++
	}
	return applied, nil
}

type dispositionSeed struct {
	serial     string
	contactKey string
	date       string
	price      int64
}

var developmentDispositions = []dispositionSeed{
	{serial: "DEV-P-005", contactKey: "buyer", date: "2026-08-15", price: 62000},
	{serial: "DEV-P-006", contactKey: "dealer", date: "2026-08-20", price: 95000},
}

func ensureDispositions(ctx context.Context, inv *inventoryContext) (int, error) {
	disposed := 0
	for _, seed := range developmentDispositions {
		record, ok := inv.records[seed.serial]
		if !ok {
			continue
		}
		if record.Status == "disposed" {
			disposed++
			continue
		}
		price := seed.price
		if _, err := inv.service.Dispose(ctx, inventory.DispositionInput{
			RecordID: record.ID, DispositionDate: seed.date,
			DispositionContactID: inv.contacts[seed.contactKey].ID, SalePriceCents: &price,
		}); err != nil {
			if errors.Is(err, inventory.ErrAlreadyDisposed) {
				disposed++
				continue
			}
			return disposed, fmt.Errorf("dispose development firearm %s: %w", seed.serial, err)
		}
		disposed++
	}
	return disposed, nil
}

func ensureCorrection(ctx context.Context, inv *inventoryContext) error {
	const serial = "DEV-R-007"
	record, ok := inv.records[serial]
	if !ok || record.Version > 1 {
		return nil
	}
	if _, err := inv.service.Correct(ctx, inventory.CorrectionInput{
		RecordID: record.ID, Reason: "Corrected importer of record after invoice review.",
		SerialNumber: record.Serial, Manufacturer: record.Manufacturer, Importer: "Marlin Imports",
		Model: record.Model, Caliber: record.Caliber, FirearmType: record.FirearmType,
		AcquisitionDate: record.AcquisitionDate, AcquisitionContactID: record.AcquisitionContactID,
		PurchasePriceCents: record.PurchasePriceCents,
	}); err != nil {
		return fmt.Errorf("correct development firearm %s: %w", serial, err)
	}
	return nil
}
