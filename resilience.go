package gateway

import (
	"sync"
	"time"
)

const (
	defaultBucketCapacity  = 10.0
	defaultRefillRate      = 5.0
	defaultMaxTenants      = 1024
	defaultFailureCutoff   = 5
	defaultCooldownSeconds = 10
)

// BreakerState represents the current fault-isolation mode of the upstream dependency guard.
type BreakerState int

const (
	// StateClosed forwards requests normally while counting consecutive upstream failures.
	StateClosed BreakerState = iota
	// StateOpen fails requests immediately with 503 until the cooldown interval elapses.
	StateOpen
	// StateHalfOpen admits a single probe request to verify upstream recovery before closing.
	StateHalfOpen
)

// BucketConfig tunes per-tenant token bucket limits and LRU eviction bounds.
type BucketConfig struct {
	Capacity        float64
	RefillPerSecond float64
	MaxTenants      int
}

// AllowRequest passes tenant identity and monotonic nanosecond timestamps cleanly.
type AllowRequest struct {
	TenantID string
	NowNano  int64
}

type tenantBucket struct {
	tokens         float64
	lastRefillNano int64
	lastSeenNano   int64
}

// TenantLimiter enforces concurrency-safe rate limits with bounded per-tenant state
// so spoofed or churned tenant IDs cannot trigger unbounded map allocation.
type TenantLimiter struct {
	mu      sync.Mutex
	cfg     BucketConfig
	buckets map[string]*tenantBucket
}

// NewTenantLimiter constructs a bounded token bucket rate limiter.
func NewTenantLimiter(cfg BucketConfig) *TenantLimiter {
	if cfg.Capacity <= 0 {
		cfg.Capacity = defaultBucketCapacity
	}
	if cfg.RefillPerSecond <= 0 {
		cfg.RefillPerSecond = defaultRefillRate
	}
	if cfg.MaxTenants <= 0 {
		cfg.MaxTenants = defaultMaxTenants
	}
	return &TenantLimiter{
		cfg:     cfg,
		buckets: make(map[string]*tenantBucket),
	}
}

func (l *TenantLimiter) evictOldestLocked() {
	var oldestKey string
	var oldestSeen int64
	first := true
	for id, bucket := range l.buckets {
		if first || bucket.lastSeenNano < oldestSeen {
			oldestKey = id
			oldestSeen = bucket.lastSeenNano
			first = false
		}
	}
	if !first {
		delete(l.buckets, oldestKey)
	}
}

func refillBucket(bucket *tenantBucket, cfg BucketConfig, nowNano int64) {
	if nowNano <= bucket.lastRefillNano {
		return
	}
	elapsedSec := float64(nowNano-bucket.lastRefillNano) / float64(time.Second)
	bucket.tokens += elapsedSec * cfg.RefillPerSecond
	if bucket.tokens > cfg.Capacity {
		bucket.tokens = cfg.Capacity
	}
	bucket.lastRefillNano = nowNano
}

func (l *TenantLimiter) getOrCreateBucketLocked(req AllowRequest) *tenantBucket {
	bucket, ok := l.buckets[req.TenantID]
	if ok {
		return bucket
	}
	if len(l.buckets) >= l.cfg.MaxTenants {
		l.evictOldestLocked()
	}
	bucket = &tenantBucket{
		tokens:         l.cfg.Capacity,
		lastRefillNano: req.NowNano,
		lastSeenNano:   req.NowNano,
	}
	l.buckets[req.TenantID] = bucket
	return bucket
}

// Allow checks and consumes a single request token for the authenticated tenant.
func (l *TenantLimiter) Allow(req AllowRequest) bool {
	if req.TenantID == "" {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	bucket := l.getOrCreateBucketLocked(req)
	refillBucket(bucket, l.cfg, req.NowNano)
	bucket.lastSeenNano = req.NowNano
	if bucket.tokens < 1.0 {
		return false
	}
	bucket.tokens -= 1.0
	return true
}

// BucketCount returns the active tracked tenant count for memory-bound verification.
func (l *TenantLimiter) BucketCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// BreakerConfig configures upstream failure thresholds and cooldown intervals.
type BreakerConfig struct {
	FailureThreshold int
	CooldownNano     int64
}

// CallOutcome records whether a forwarded request succeeded downstream.
type CallOutcome struct {
	Succeeded bool
	NowNano   int64
}

// CircuitBreaker isolates flaky downstream services across concurrent HTTP workers.
type CircuitBreaker struct {
	mu           sync.Mutex
	cfg          BreakerConfig
	state        BreakerState
	failures     int
	openedAtNano int64
	halfOpenBusy bool
}

// NewCircuitBreaker returns an initialized closed-state CircuitBreaker.
func NewCircuitBreaker(cfg BreakerConfig) *CircuitBreaker {
	if cfg.FailureThreshold <= 0 {
		cfg.FailureThreshold = defaultFailureCutoff
	}
	if cfg.CooldownNano <= 0 {
		cfg.CooldownNano = int64(defaultCooldownSeconds * time.Second)
	}
	return &CircuitBreaker{
		cfg:   cfg,
		state: StateClosed,
	}
}

// Allow gates inbound requests based on circuit breaker state and cooldown window.
func (cb *CircuitBreaker) Allow(nowNano int64) bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if cb.state == StateClosed {
		return true
	}
	if cb.state == StateOpen {
		if nowNano-cb.openedAtNano < cb.cfg.CooldownNano {
			return false
		}
		cb.state = StateHalfOpen
		cb.halfOpenBusy = true
		return true
	}
	if cb.halfOpenBusy {
		return false
	}
	cb.halfOpenBusy = true
	return true
}

// RecordResult updates consecutive failure counts and transitions open or closed states.
func (cb *CircuitBreaker) RecordResult(res CallOutcome) {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.halfOpenBusy = false
	if res.Succeeded {
		cb.failures = 0
		cb.state = StateClosed
		return
	}
	cb.failures++
	if cb.state == StateHalfOpen || cb.failures >= cb.cfg.FailureThreshold {
		cb.state = StateOpen
		cb.openedAtNano = res.NowNano
	}
}

// State reports the current breaker state under mutex synchronization.
func (cb *CircuitBreaker) State() BreakerState {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	return cb.state
}
