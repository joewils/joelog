package geoip

import (
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"strings"
)

// countryResolver is the lookup surface the guard depends on, allowing tests to
// substitute a deterministic stub for the embedded database.
type countryResolver interface {
	CountryISO(ip net.IP) (string, error)
}

// Guard blocks requests whose client IP resolves to a country outside the
// configured allow-list. It fails open on lookup gaps so a data miss or resolver
// error never blocks legitimate traffic.
type Guard struct {
	resolver       countryResolver
	allowed        map[string]struct{}
	trustedProxies []*net.IPNet
	logger         *slog.Logger
}

// GuardOptions configures a Guard.
type GuardOptions struct {
	Resolver         countryResolver
	AllowedCountries []string
	TrustedProxies   []*net.IPNet
	Logger           *slog.Logger
}

// NewGuard builds a Guard from the supplied options.
func NewGuard(options GuardOptions) *Guard {
	allowed := make(map[string]struct{}, len(options.AllowedCountries))
	for _, code := range options.AllowedCountries {
		code = strings.ToUpper(strings.TrimSpace(code))
		if code != "" {
			allowed[code] = struct{}{}
		}
	}
	logger := options.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Guard{
		resolver:       options.Resolver,
		allowed:        allowed,
		trustedProxies: options.TrustedProxies,
		logger:         logger,
	}
}

// Middleware wraps next, rejecting disallowed-country requests with 403.
func (guard *Guard) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if guard.allow(request) {
			next.ServeHTTP(response, request)
			return
		}
		response.Header().Set("Cache-Control", "no-store")
		http.Error(response, "This service is not available in your region.", http.StatusForbidden)
	})
}

func (guard *Guard) allow(request *http.Request) bool {
	ip := ClientIP(request, guard.trustedProxies)
	// Loopback, private, and link-local peers (health checks, the proxy hop,
	// and local development) are always allowed.
	if ip == nil || isNonGlobal(ip) {
		return true
	}
	country, err := guard.resolver.CountryISO(ip)
	if err != nil {
		guard.logger.Warn("geoip lookup failed; allowing request", "error", err)
		return true
	}
	if country == "" {
		return true
	}
	if _, ok := guard.allowed[strings.ToUpper(country)]; ok {
		return true
	}
	guard.logger.Info("geoip blocked request",
		"country", country,
		"client_hash", hashIP(ip),
		"method", request.Method,
		"path", truncatePath(request.URL.Path),
	)
	return false
}

// ClientIP resolves the originating client address. When the immediate peer is a
// trusted proxy, it walks X-Forwarded-For from right to left, skipping trusted
// hops, so a client cannot spoof its country with a forged header. Otherwise it
// returns the direct peer address.
func ClientIP(request *http.Request, trustedProxies []*net.IPNet) net.IP {
	remoteIP := parseHostIP(request.RemoteAddr)
	if remoteIP == nil {
		return nil
	}
	if !ipInAny(remoteIP, trustedProxies) {
		return remoteIP
	}
	forwarded := request.Header.Get("X-Forwarded-For")
	if forwarded == "" {
		return remoteIP
	}
	parts := strings.Split(forwarded, ",")
	for index := len(parts) - 1; index >= 0; index-- {
		candidate := net.ParseIP(strings.TrimSpace(parts[index]))
		if candidate == nil || ipInAny(candidate, trustedProxies) {
			continue
		}
		return candidate
	}
	return remoteIP
}

func parseHostIP(remoteAddr string) net.IP {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	return net.ParseIP(strings.TrimSpace(host))
}

func ipInAny(ip net.IP, networks []*net.IPNet) bool {
	for _, network := range networks {
		if network != nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

func isNonGlobal(ip net.IP) bool {
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified()
}

func hashIP(ip net.IP) string {
	sum := sha256.Sum256(ip)
	return hex.EncodeToString(sum[:])[:12]
}

func truncatePath(path string) string {
	const max = 48
	if len(path) > max {
		return path[:max]
	}
	return path
}
