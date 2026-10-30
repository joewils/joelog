package delegation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"sync"
	"time"
)

type requestBudget struct {
	start time.Time
	count int
}

type RequestGuard struct {
	mu       sync.Mutex
	budgets  map[string]requestBudget
	active   map[string]int
	limit    int
	inFlight chan struct{}
}

func NewRequestGuard(perMinute, concurrent int) *RequestGuard {
	return &RequestGuard{budgets: make(map[string]requestBudget),
		active: make(map[string]int), limit: perMinute, inFlight: make(chan struct{}, concurrent)}
}

func (g *RequestGuard) Allow(key string) bool {
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	budget := g.budgets[key]
	if now.Sub(budget.start) >= time.Minute {
		budget = requestBudget{start: now}
	}
	if len(g.budgets) >= 4096 {
		for k, b := range g.budgets {
			if now.Sub(b.start) >= time.Minute {
				delete(g.budgets, k)
			}
		}
	}
	_, existing := g.budgets[key]
	if budget.count >= g.limit || (!existing && len(g.budgets) >= 4096) {
		return false
	}
	budget.count++
	g.budgets[key] = budget
	return true
}

func (g *RequestGuard) Handler(next http.Handler, identity func(*http.Request) string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := identity(r)
		if !g.Allow(key) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "request limit exceeded", http.StatusTooManyRequests)
			return
		}
		g.mu.Lock()
		if g.active[key] >= max(1, cap(g.inFlight)/4) {
			g.mu.Unlock()
			w.Header().Set("Retry-After", "1")
			http.Error(w, "identity concurrency limit reached", http.StatusTooManyRequests)
			return
		}
		g.active[key]++
		g.mu.Unlock()
		defer func() {
			g.mu.Lock()
			g.active[key]--
			if g.active[key] == 0 {
				delete(g.active, key)
			}
			g.mu.Unlock()
		}()
		select {
		case g.inFlight <- struct{}{}:
			defer func() { <-g.inFlight }()
		default:
			w.Header().Set("Retry-After", "1")
			http.Error(w, "server concurrency limit reached", http.StatusTooManyRequests)
			return
		}
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			http.Error(w, "request identifier unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("X-Request-ID", hex.EncodeToString(id[:]))
		w.Header().Set("Cache-Control", "no-store")
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func PeerIdentity(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
