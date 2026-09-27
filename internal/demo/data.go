package demo

import (
	"fmt"
	"time"

	"github.com/joewils/joeffl/internal/inventory"
)

type contactSeed struct {
	key   string
	input inventory.ContactInput
}

type locationSeed struct {
	key    string
	parent string
	input  inventory.LocationInput
}

type catalogEntry struct {
	manufacturer string
	model        string
	caliber      string
	firearmType  string
	longGun      bool
	price        int64
}

type possessionSeed struct {
	index        int
	status       inventory.PossessionStatus
	locationKey  string
	custodianKey string
	notes        string
}

type dispositionSeed struct {
	index      int
	contactKey string
	price      int64
}

type collectionSpec struct {
	key           string
	displayName   string
	licenseName   string
	longGunBook   string
	handgunBook   string
	serialPrefix  string
	firearmCount  int
	catalogOffset int
	firstDate     time.Time
	contacts      []contactSeed
	locations     []locationSeed
	storageKeys   []string
	possession    []possessionSeed
	dispositions  []dispositionSeed
	correction    int
	documents     []int
	auditName     string
}

type firearmSeed struct {
	serial string
	entry  catalogEntry
	date   string
	price  int64
	book   string
	store  string
}

var catalog = []catalogEntry{
	{"Ruger", "10/22 Carbine", ".22 LR", "Rifle", true, 32900},
	{"Glock", "19 Gen5", "9mm", "Pistol", false, 57900},
	{"Remington", "870 Express", "12 Gauge", "Shotgun", true, 44900},
	{"Smith & Wesson", "Model 686", ".357 Magnum", "Revolver", false, 94900},
	{"Henry", "Big Boy", ".357 Magnum", "Rifle", true, 99900},
	{"SIG Sauer", "P320 Compact", "9mm", "Pistol", false, 64900},
	{"Mossberg", "500 Field", "20 Gauge", "Shotgun", true, 42900},
	{"Colt", "1911 Government", ".45 ACP", "Pistol", false, 109900},
	{"Savage Arms", "110 Hunter", ".308 Winchester", "Rifle", true, 82900},
	{"Ruger", "Mark IV Target", ".22 LR", "Pistol", false, 54900},
	{"Browning", "Citori 725", "12 Gauge", "Shotgun", true, 289900},
	{"CZ", "75 B", "9mm", "Pistol", false, 69900},
	{"Winchester", "Model 70 Featherweight", ".30-06 Springfield", "Rifle", true, 124900},
	{"Smith & Wesson", "M&P Shield Plus", "9mm", "Pistol", false, 49900},
	{"Marlin", "1895 Guide Gun", ".45-70 Government", "Rifle", true, 119900},
	{"Heckler & Koch", "VP9", "9mm", "Pistol", false, 79900},
	{"Beretta", "A300 Outlander", "12 Gauge", "Shotgun", true, 79900},
	{"Ruger", "GP100", ".357 Magnum", "Revolver", false, 89900},
	{"Tikka", "T3x Lite", "6.5 Creedmoor", "Rifle", true, 74900},
	{"Springfield Armory", "Hellcat", "9mm", "Pistol", false, 56900},
	{"Springfield Armory", "M1A Standard", ".308 Winchester", "Rifle", true, 179900},
	{"Walther", "PDP Compact", "9mm", "Pistol", false, 69900},
	{"Benelli", "Montefeltro", "20 Gauge", "Shotgun", true, 119900},
	{"Colt", "Python", ".357 Magnum", "Revolver", false, 149900},
	{"CZ", "457 American", ".22 LR", "Rifle", true, 64900},
	{"Kimber", "Micro 9", "9mm", "Pistol", false, 72900},
	{"Browning", "X-Bolt Hunter", ".270 Winchester", "Rifle", true, 99900},
	{"Smith & Wesson", "Model 29", ".44 Magnum", "Revolver", false, 119900},
	{"Stoeger", "Coach Gun", "12 Gauge", "Shotgun", true, 49900},
	{"Ruger", "LCP MAX", ".380 ACP", "Pistol", false, 44900},
	{"Bergara", "B-14 Ridge", "6.5 Creedmoor", "Rifle", true, 94900},
	{"FN", "509 Tactical", "9mm", "Pistol", false, 89900},
	{"Henry", "Golden Boy", ".22 LR", "Rifle", true, 59900},
	{"Taurus", "Model 856", ".38 Special", "Revolver", false, 36900},
	{"Winchester", "SXP Defender", "12 Gauge", "Shotgun", true, 39900},
	{"Ruger", "Super Blackhawk", ".44 Magnum", "Revolver", false, 104900},
	{"Mauser", "M18", ".308 Winchester", "Rifle", true, 69900},
	{"SIG Sauer", "P365 XL", "9mm", "Pistol", false, 67900},
	{"Weatherby", "Vanguard", ".300 Winchester Magnum", "Rifle", true, 79900},
	{"Browning", "Buck Mark", ".22 LR", "Pistol", false, 49900},
}

var collectionSpecs = []collectionSpec{
	{
		key: "personal", displayName: "Personal", licenseName: "Personal Collection",
		longGunBook: "Personal Rifles & Shotguns", handgunBook: "Personal Handguns",
		serialPrefix: "DEMO-P", firearmCount: 50, catalogOffset: 0,
		firstDate: time.Date(2019, time.March, 2, 0, 0, 0, 0, time.UTC),
		contacts: []contactSeed{
			{key: "dealer", input: inventory.ContactInput{ContactType: inventory.ContactBusiness, DisplayName: "Riverbend Outfitters", FFLNumber: "9-99-999-99-9A-10001", FFLExpirationDate: "2028-06-30", AddressLine1: "410 Demo Commerce Way", City: "Springfield", StateCode: "IL", PostalCode: "62701", CountryCode: "US"}},
			{key: "seller", input: inventory.ContactInput{ContactType: inventory.ContactPerson, DisplayName: "Morgan Example", AddressLine1: "12 Sample Street", City: "Peoria", StateCode: "IL", PostalCode: "61602", CountryCode: "US"}},
			{key: "buyer", input: inventory.ContactInput{ContactType: inventory.ContactPerson, DisplayName: "Casey Placeholder", AddressLine1: "88 Fictional Lane", City: "Decatur", StateCode: "IL", PostalCode: "62521", CountryCode: "US"}},
			{key: "gunsmith", input: inventory.ContactInput{ContactType: inventory.ContactBusiness, DisplayName: "Demo Precision Gunsmithing", AddressLine1: "7 Workshop Row", City: "Champaign", StateCode: "IL", PostalCode: "61820", CountryCode: "US"}},
			{key: "consignment", input: inventory.ContactInput{ContactType: inventory.ContactBusiness, DisplayName: "Prairie Consignment Co.", AddressLine1: "300 Market Plaza", City: "Bloomington", StateCode: "IL", PostalCode: "61701", CountryCode: "US"}},
		},
		locations: []locationSeed{
			{key: "home", input: inventory.LocationInput{Name: "Home", Kind: inventory.LocationPremises, AddressLine1: "100 Demo Avenue", City: "Springfield", StateCode: "IL", PostalCode: "62704", CountryCode: "US"}},
			{key: "basement-safe", parent: "home", input: inventory.LocationInput{Name: "Basement Safe", Kind: inventory.LocationContainer}},
			{key: "basement-top", parent: "basement-safe", input: inventory.LocationInput{Name: "Basement Safe Top Shelf", Kind: inventory.LocationPosition}},
			{key: "basement-middle", parent: "basement-safe", input: inventory.LocationInput{Name: "Basement Safe Middle Shelf", Kind: inventory.LocationPosition}},
			{key: "basement-bottom", parent: "basement-safe", input: inventory.LocationInput{Name: "Basement Safe Bottom Shelf", Kind: inventory.LocationPosition}},
			{key: "basement-door", parent: "basement-safe", input: inventory.LocationInput{Name: "Basement Safe Door Panel", Kind: inventory.LocationPosition}},
			{key: "bedroom-safe", parent: "home", input: inventory.LocationInput{Name: "Bedroom Safe", Kind: inventory.LocationContainer}},
			{key: "bedroom-top", parent: "bedroom-safe", input: inventory.LocationInput{Name: "Bedroom Safe Upper Tray", Kind: inventory.LocationPosition}},
			{key: "bedroom-bottom", parent: "bedroom-safe", input: inventory.LocationInput{Name: "Bedroom Safe Lower Tray", Kind: inventory.LocationPosition}},
			{key: "office-cabinet", parent: "home", input: inventory.LocationInput{Name: "Office Cabinet", Kind: inventory.LocationContainer}},
			{key: "office-rack", parent: "office-cabinet", input: inventory.LocationInput{Name: "Office Cabinet Rack", Kind: inventory.LocationPosition}},
			{key: "closet-vault", parent: "home", input: inventory.LocationInput{Name: "Closet Vault", Kind: inventory.LocationContainer}},
			{key: "truck", input: inventory.LocationInput{Name: "Truck Console Vault", Kind: inventory.LocationMobile}},
			{key: "range-bag", input: inventory.LocationInput{Name: "Range Bag", Kind: inventory.LocationMobile}},
			{key: "gunsmith-shop", input: inventory.LocationInput{Name: "Gunsmith Bench", Kind: inventory.LocationExternal, AddressLine1: "7 Workshop Row", City: "Champaign", StateCode: "IL", PostalCode: "61820", CountryCode: "US"}},
			{key: "storage-unit", input: inventory.LocationInput{Name: "Off-site Storage Unit", Kind: inventory.LocationExternal, AddressLine1: "9 Vault Court", City: "Chatham", StateCode: "IL", PostalCode: "62629", CountryCode: "US"}},
		},
		storageKeys: []string{"basement-top", "basement-middle", "basement-bottom", "basement-door", "bedroom-top", "bedroom-bottom", "office-rack", "closet-vault"},
		possession: []possessionSeed{
			{index: 2, status: inventory.PossessionWithGunsmith, locationKey: "gunsmith-shop", custodianKey: "gunsmith", notes: "Trigger job and cleaning."},
			{index: 5, status: inventory.PossessionOnConsignment, custodianKey: "consignment", notes: "Listed for consignment sale."},
			{index: 8, status: inventory.PossessionInTransit, locationKey: "truck", notes: "Heading to the range."},
			{index: 11, status: inventory.PossessionStored, locationKey: "storage-unit", notes: "Moved to off-site storage."},
			{index: 14, status: inventory.PossessionStored, locationKey: "bedroom-top", notes: "Moved for easier access."},
			{index: 17, status: inventory.PossessionLost, notes: "Missing after move; under review."},
		},
		dispositions: []dispositionSeed{{index: 20, contactKey: "buyer", price: 45000}, {index: 23, contactKey: "dealer", price: 61000}, {index: 26, contactKey: "buyer", price: 38000}, {index: 29, contactKey: "consignment", price: 72000}, {index: 32, contactKey: "dealer", price: 55000}},
		correction:   4,
		documents:    []int{0, 1, 3},
		auditName:    "Personal Annual Inventory",
	},
	{
		key: "family", displayName: "Family", licenseName: "Family Collection",
		longGunBook: "Family Long Guns", handgunBook: "Family Handguns",
		serialPrefix: "DEMO-F", firearmCount: 70, catalogOffset: 7,
		firstDate: time.Date(2018, time.June, 9, 0, 0, 0, 0, time.UTC),
		contacts: []contactSeed{
			{key: "dealer", input: inventory.ContactInput{ContactType: inventory.ContactBusiness, DisplayName: "Lakeside Sporting Goods", FFLNumber: "9-99-999-99-9A-20002", FFLExpirationDate: "2028-09-30", AddressLine1: "55 Demo Harbor Road", City: "Madison", StateCode: "WI", PostalCode: "53703", CountryCode: "US"}},
			{key: "seller", input: inventory.ContactInput{ContactType: inventory.ContactPerson, DisplayName: "Estate of R. Sample", AddressLine1: "1 Heritage Drive", City: "Janesville", StateCode: "WI", PostalCode: "53545", CountryCode: "US"}},
			{key: "buyer", input: inventory.ContactInput{ContactType: inventory.ContactPerson, DisplayName: "Jordan Fictitious", AddressLine1: "42 Placeholder Court", City: "Waukesha", StateCode: "WI", PostalCode: "53186", CountryCode: "US"}},
			{key: "gunsmith", input: inventory.ContactInput{ContactType: inventory.ContactBusiness, DisplayName: "Northwoods Gun Works", AddressLine1: "18 Timber Trail", City: "Wausau", StateCode: "WI", PostalCode: "54401", CountryCode: "US"}},
			{key: "consignment", input: inventory.ContactInput{ContactType: inventory.ContactBusiness, DisplayName: "Heritage Auction House", AddressLine1: "600 Gallery Street", City: "Milwaukee", StateCode: "WI", PostalCode: "53202", CountryCode: "US"}},
		},
		locations: []locationSeed{
			{key: "family-home", input: inventory.LocationInput{Name: "Family Home", Kind: inventory.LocationPremises, AddressLine1: "200 Example Boulevard", City: "Madison", StateCode: "WI", PostalCode: "53711", CountryCode: "US"}},
			{key: "gun-room-safe", parent: "family-home", input: inventory.LocationInput{Name: "Gun Room Safe", Kind: inventory.LocationContainer}},
			{key: "gun-room-top", parent: "gun-room-safe", input: inventory.LocationInput{Name: "Gun Room Safe Top Shelf", Kind: inventory.LocationPosition}},
			{key: "gun-room-middle", parent: "gun-room-safe", input: inventory.LocationInput{Name: "Gun Room Safe Middle Rack", Kind: inventory.LocationPosition}},
			{key: "gun-room-bottom", parent: "gun-room-safe", input: inventory.LocationInput{Name: "Gun Room Safe Bottom Rack", Kind: inventory.LocationPosition}},
			{key: "hall-cabinet", parent: "family-home", input: inventory.LocationInput{Name: "Hall Closet Cabinet", Kind: inventory.LocationContainer}},
			{key: "hall-rack", parent: "hall-cabinet", input: inventory.LocationInput{Name: "Hall Closet Rack", Kind: inventory.LocationPosition}},
			{key: "cabin", input: inventory.LocationInput{Name: "Lake Cabin", Kind: inventory.LocationPremises, AddressLine1: "3 Shoreline Path", City: "Minocqua", StateCode: "WI", PostalCode: "54548", CountryCode: "US"}},
			{key: "cabin-safe", parent: "cabin", input: inventory.LocationInput{Name: "Cabin Safe", Kind: inventory.LocationContainer}},
			{key: "cabin-top", parent: "cabin-safe", input: inventory.LocationInput{Name: "Cabin Safe Upper Rack", Kind: inventory.LocationPosition}},
			{key: "cabin-bottom", parent: "cabin-safe", input: inventory.LocationInput{Name: "Cabin Safe Lower Rack", Kind: inventory.LocationPosition}},
			{key: "farm", input: inventory.LocationInput{Name: "Grandparents' Farm", Kind: inventory.LocationPremises, AddressLine1: "4500 County Road Demo", City: "Baraboo", StateCode: "WI", PostalCode: "53913", CountryCode: "US"}},
			{key: "farm-vault", parent: "farm", input: inventory.LocationInput{Name: "Farmhouse Vault", Kind: inventory.LocationContainer}},
			{key: "farm-left", parent: "farm-vault", input: inventory.LocationInput{Name: "Farmhouse Vault Left Rack", Kind: inventory.LocationPosition}},
			{key: "farm-right", parent: "farm-vault", input: inventory.LocationInput{Name: "Farmhouse Vault Right Rack", Kind: inventory.LocationPosition}},
			{key: "barn-cabinet", parent: "farm", input: inventory.LocationInput{Name: "Barn Cabinet", Kind: inventory.LocationContainer}},
			{key: "hunting-truck", input: inventory.LocationInput{Name: "Hunting Truck", Kind: inventory.LocationMobile}},
			{key: "duffel", input: inventory.LocationInput{Name: "Travel Duffel", Kind: inventory.LocationMobile}},
			{key: "bank-box", input: inventory.LocationInput{Name: "Bank Vault Box", Kind: inventory.LocationExternal, AddressLine1: "1 Savings Plaza", City: "Madison", StateCode: "WI", PostalCode: "53703", CountryCode: "US"}},
			{key: "auction-house", input: inventory.LocationInput{Name: "Auction House Floor", Kind: inventory.LocationExternal, AddressLine1: "600 Gallery Street", City: "Milwaukee", StateCode: "WI", PostalCode: "53202", CountryCode: "US"}},
		},
		storageKeys: []string{"gun-room-top", "gun-room-middle", "gun-room-bottom", "hall-rack", "cabin-top", "cabin-bottom", "farm-left", "farm-right", "barn-cabinet"},
		possession: []possessionSeed{
			{index: 3, status: inventory.PossessionWithGunsmith, custodianKey: "gunsmith", notes: "Stock refinishing."},
			{index: 6, status: inventory.PossessionOnConsignment, locationKey: "auction-house", custodianKey: "consignment", notes: "Consigned for the spring auction."},
			{index: 9, status: inventory.PossessionInTransit, locationKey: "hunting-truck", notes: "Heading to deer camp."},
			{index: 12, status: inventory.PossessionStored, locationKey: "cabin-top", notes: "Moved to the cabin for the season."},
			{index: 15, status: inventory.PossessionStored, locationKey: "farm-right", notes: "Returned to the farm."},
			{index: 18, status: inventory.PossessionStolen, notes: "Reported stolen from vehicle."},
			{index: 21, status: inventory.PossessionInTransit, locationKey: "duffel", notes: "Packed for travel."},
		},
		dispositions: []dispositionSeed{{index: 24, contactKey: "buyer", price: 52000}, {index: 27, contactKey: "dealer", price: 88000}, {index: 30, contactKey: "consignment", price: 125000}, {index: 33, contactKey: "buyer", price: 41000}, {index: 36, contactKey: "dealer", price: 67000}},
		correction:   1,
		documents:    []int{0, 2, 4},
		auditName:    "Family Estate Inventory",
	},
}

func (spec collectionSpec) firearms() []firearmSeed {
	seeds := make([]firearmSeed, spec.firearmCount)
	for index := range seeds {
		entry := catalog[(spec.catalogOffset+index*3)%len(catalog)]
		seed := firearmSeed{
			serial: fmt.Sprintf("%s-%03d", spec.serialPrefix, index+1),
			entry:  entry,
			date:   spec.firstDate.AddDate(0, 0, index*37).Format("2006-01-02"),
			price:  entry.price + int64(index%5)*2500,
			book:   "handgun",
		}
		if entry.longGun {
			seed.book = "long_gun"
		}
		if index%7 != 3 {
			seed.store = spec.storageKeys[index%len(spec.storageKeys)]
		}
		seeds[index] = seed
	}
	return seeds
}
