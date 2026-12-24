package geoip

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func openEmbeddedResolver(t *testing.T) *Resolver {
	t.Helper()
	resolver, err := NewResolver()
	if errors.Is(err, ErrDatabaseNotEmbedded) {
		t.Skip("GeoLite2 database not downloaded; run make geoip")
	}
	if err != nil {
		t.Fatalf("open embedded database: %v", err)
	}
	return resolver
}

func TestResolverEmbeddedDatabaseResolvesUS(t *testing.T) {
	resolver := openEmbeddedResolver(t)
	defer resolver.Close()

	country, err := resolver.CountryISO(net.ParseIP("8.8.8.8"))
	if err != nil {
		t.Fatalf("lookup 8.8.8.8: %v", err)
	}
	if country != "US" {
		t.Fatalf("expected US for 8.8.8.8, got %q", country)
	}
}

func TestResolverPrivateAddressHasNoCountry(t *testing.T) {
	resolver := openEmbeddedResolver(t)
	defer resolver.Close()

	country, err := resolver.CountryISO(net.ParseIP("10.1.2.3"))
	if err != nil {
		t.Fatalf("lookup private address: %v", err)
	}
	if country != "" {
		t.Fatalf("expected empty country for private address, got %q", country)
	}
}

type stubResolver struct {
	country string
	err     error
}

func (stub stubResolver) CountryISO(net.IP) (string, error) {
	return stub.country, stub.err
}

func newTestGuard(t *testing.T, resolver countryResolver) *Guard {
	t.Helper()
	_, loopback4, _ := net.ParseCIDR("127.0.0.0/8")
	_, loopback6, _ := net.ParseCIDR("::1/128")
	return NewGuard(GuardOptions{
		Resolver:         resolver,
		AllowedCountries: []string{"US"},
		TrustedProxies:   []*net.IPNet{loopback4, loopback6},
	})
}

func serveThroughGuard(guard *Guard, request *http.Request) *httptest.ResponseRecorder {
	handler := guard.Middleware(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusOK)
	}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func TestGuardAllowsAllowedCountry(t *testing.T) {
	guard := newTestGuard(t, stubResolver{country: "US"})
	request := httptest.NewRequest(http.MethodGet, "http://example.com/app", nil)
	request.RemoteAddr = "127.0.0.1:5000"
	request.Header.Set("X-Forwarded-For", "203.0.113.10")

	recorder := serveThroughGuard(guard, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", recorder.Code)
	}
}

func TestGuardBlocksDisallowedCountry(t *testing.T) {
	guard := newTestGuard(t, stubResolver{country: "GB"})
	request := httptest.NewRequest(http.MethodGet, "http://example.com/app", nil)
	request.RemoteAddr = "127.0.0.1:5000"
	request.Header.Set("X-Forwarded-For", "203.0.113.10")

	recorder := serveThroughGuard(guard, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", recorder.Code)
	}
}

func TestGuardAllowsLoopbackClient(t *testing.T) {
	guard := newTestGuard(t, stubResolver{country: "GB"})
	request := httptest.NewRequest(http.MethodGet, "http://example.com/healthz", nil)
	request.RemoteAddr = "127.0.0.1:5000"

	recorder := serveThroughGuard(guard, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200 for loopback client, got %d", recorder.Code)
	}
}

func TestGuardFailsOpenOnLookupError(t *testing.T) {
	guard := newTestGuard(t, stubResolver{err: net.UnknownNetworkError("boom")})
	request := httptest.NewRequest(http.MethodGet, "http://example.com/app", nil)
	request.RemoteAddr = "127.0.0.1:5000"
	request.Header.Set("X-Forwarded-For", "203.0.113.10")

	recorder := serveThroughGuard(guard, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200 on lookup error (fail open), got %d", recorder.Code)
	}
}

func TestGuardIgnoresForwardedHeaderFromUntrustedPeer(t *testing.T) {
	// A direct (non-proxy) client must not spoof a US origin via X-Forwarded-For.
	guard := newTestGuard(t, stubResolver{country: "GB"})
	request := httptest.NewRequest(http.MethodGet, "http://example.com/app", nil)
	request.RemoteAddr = "198.51.100.7:5000"
	request.Header.Set("X-Forwarded-For", "8.8.8.8")

	recorder := serveThroughGuard(guard, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when forwarded header is untrusted, got %d", recorder.Code)
	}
}

func TestClientIPTrustedProxyWalksForwardedChain(t *testing.T) {
	_, loopback, _ := net.ParseCIDR("127.0.0.0/8")
	trusted := []*net.IPNet{loopback}

	request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	request.RemoteAddr = "127.0.0.1:5000"
	request.Header.Set("X-Forwarded-For", "203.0.113.10, 127.0.0.9")

	ip := ClientIP(request, trusted)
	if got := ip.String(); got != "203.0.113.10" {
		t.Fatalf("expected client 203.0.113.10, got %s", got)
	}
}

func TestClientIPUntrustedPeerReturnsRemoteAddr(t *testing.T) {
	_, loopback, _ := net.ParseCIDR("127.0.0.0/8")
	trusted := []*net.IPNet{loopback}

	request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	request.RemoteAddr = "198.51.100.7:5000"
	request.Header.Set("X-Forwarded-For", "8.8.8.8")

	ip := ClientIP(request, trusted)
	if got := ip.String(); got != "198.51.100.7" {
		t.Fatalf("expected remote 198.51.100.7, got %s", got)
	}
}
