package demo

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	triggerRetryAfter = time.Minute
	resetTimeout      = 5 * time.Minute
)

// ResetTrigger starts a background demo reset when a visitor arrives and the
// demo collections are older than ResetInterval.
type ResetTrigger struct {
	service   *Service
	mu        sync.Mutex
	nextCheck time.Time
	running   bool
	done      chan struct{}
}

func (service *Service) ResetTrigger() *ResetTrigger {
	return &ResetTrigger{service: service}
}

func (trigger *ResetTrigger) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if !strings.HasPrefix(request.URL.Path, "/static/") && request.URL.Path != "/healthz" {
			trigger.maybeReset()
		}
		next.ServeHTTP(response, request)
	})
}

func (trigger *ResetTrigger) maybeReset() {
	now := trigger.service.now()
	trigger.mu.Lock()
	defer trigger.mu.Unlock()
	if trigger.running || now.Before(trigger.nextCheck) {
		return
	}
	trigger.running = true
	trigger.nextCheck = now.Add(triggerRetryAfter)
	trigger.done = make(chan struct{})
	go trigger.run(trigger.done)
}

func (trigger *ResetTrigger) run(done chan struct{}) {
	defer close(done)
	next := time.Time{}
	defer func() {
		trigger.mu.Lock()
		trigger.running = false
		if !next.IsZero() {
			trigger.nextCheck = next
		}
		trigger.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), resetTimeout)
	defer cancel()
	logger := trigger.service.logger
	seededAt, seeded, err := trigger.service.SeededAt(ctx)
	if err != nil {
		logger.Error("check demo age", "error", err)
		return
	}
	if seeded && trigger.service.now().Before(seededAt.Add(ResetInterval)) {
		next = seededAt.Add(ResetInterval)
		return
	}
	result, err := trigger.service.Reset(ctx, false)
	if errors.Is(err, ErrNotDue) {
		return
	}
	if err != nil {
		logger.Error("reset demo", "error", err)
		return
	}
	logger.Info("demo reset", "generation", result.Generation)
	if resetAt, err := time.Parse(time.RFC3339Nano, result.SeededAt); err == nil {
		next = resetAt.Add(ResetInterval)
	}
}

// wait blocks until the in-flight reset, if any, finishes. Used by tests.
func (trigger *ResetTrigger) wait() {
	trigger.mu.Lock()
	done := trigger.done
	trigger.mu.Unlock()
	if done != nil {
		<-done
	}
}
