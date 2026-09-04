package adminweb

import (
	"sync"
	"time"
)

type limitEntry struct {
	expires time.Time
	count   int
}

type rateLimiter struct {
	mu      sync.Mutex
	entries map[string]limitEntry
	now     func() time.Time
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{entries: make(map[string]limitEntry), now: time.Now}
}

func (limiter *rateLimiter) allow(key string, maximum int, window time.Duration) bool {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	now := limiter.now()
	entry, ok := limiter.entries[key]
	if !ok || !now.Before(entry.expires) {
		limiter.entries[key] = limitEntry{expires: now.Add(window), count: 1}
		if len(limiter.entries) > 10_000 {
			for entryKey, candidate := range limiter.entries {
				if !now.Before(candidate.expires) {
					delete(limiter.entries, entryKey)
				}
			}
		}
		return true
	}
	if entry.count >= maximum {
		return false
	}
	entry.count++
	limiter.entries[key] = entry
	return true
}
