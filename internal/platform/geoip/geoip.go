// Package geoip provides coarse, country-level source filtering for inbound
// HTTP requests using an embedded MaxMind GeoLite2-Country database.
//
// The database is downloaded by scripts/update-geoip.sh (`make geoip`) into
// data/GeoLite2-Country.mmdb and embedded at build time. It is licensed by
// MaxMind under separate terms and must not be committed. Lookups are
// country-only; the package intentionally exposes no city, ASN, or coordinate
// data.
package geoip

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

const embeddedCountryDBPath = "data/GeoLite2-Country.mmdb"

// data/README.md is tracked so this pattern matches even when the database
// has not been downloaded.
//
//go:embed data/*
var embeddedData embed.FS

// ErrDatabaseNotEmbedded reports a binary built without running `make geoip`.
var ErrDatabaseNotEmbedded = errors.New("geoip database was not embedded at build time; run make geoip and rebuild")

// Resolver answers ISO country-code lookups from a MaxMind country database.
type Resolver struct {
	reader *maxminddb.Reader
}

// NewResolver opens the database embedded at build time.
func NewResolver() (*Resolver, error) {
	database, err := embeddedData.ReadFile(embeddedCountryDBPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrDatabaseNotEmbedded
	}
	if err != nil {
		return nil, fmt.Errorf("read embedded country database: %w", err)
	}
	return NewResolverFromBytes(database)
}

// NewResolverFromBytes opens a country database from raw .mmdb bytes.
func NewResolverFromBytes(database []byte) (*Resolver, error) {
	reader, err := maxminddb.FromBytes(database)
	if err != nil {
		return nil, fmt.Errorf("open country database: %w", err)
	}
	return &Resolver{reader: reader}, nil
}

// CountryISO returns the ISO 3166-1 alpha-2 code (for example "US") for an IP,
// or an empty string when the address is unknown or unallocated.
func (resolver *Resolver) CountryISO(ip net.IP) (string, error) {
	if resolver == nil || resolver.reader == nil {
		return "", errors.New("geoip resolver is not initialized")
	}
	if ip == nil {
		return "", nil
	}
	var record struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	if err := resolver.reader.Lookup(ip, &record); err != nil {
		return "", fmt.Errorf("country lookup: %w", err)
	}
	return record.Country.ISOCode, nil
}

// BuildTime reports when the loaded database was generated, for startup logging.
func (resolver *Resolver) BuildTime() time.Time {
	if resolver == nil || resolver.reader == nil {
		return time.Time{}
	}
	return time.Unix(int64(resolver.reader.Metadata.BuildEpoch), 0).UTC()
}

// Close releases the underlying database reader.
func (resolver *Resolver) Close() error {
	if resolver == nil || resolver.reader == nil {
		return nil
	}
	return resolver.reader.Close()
}
