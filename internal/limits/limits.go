// Package limits implements per-tenant rate limiting and monthly spend budgets.
package limits

import (
	"sync"
	"time"
)

// RateLimiter is a per-tenant token bucket refilled continuously at rpm/60 tokens
// per second with a burst equal to rpm.
type RateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	now     func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

func NewRateLimiter() *RateLimiter {
	return &RateLimiter{buckets: map[string]*bucket{}, now: time.Now}
}

// Allow consumes one token for tenant. rpm <= 0 means unlimited. When denied it
// returns how long until a token is available, for the Retry-After header.
func (l *RateLimiter) Allow(tenant string, rpm int) (bool, time.Duration) {
	if rpm <= 0 {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	capacity := float64(rpm)
	rate := capacity / 60.0
	b, ok := l.buckets[tenant]
	if !ok {
		b = &bucket{tokens: capacity, last: now}
		l.buckets[tenant] = b
	}
	b.tokens = min(capacity, b.tokens+now.Sub(b.last).Seconds()*rate)
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := time.Duration((1 - b.tokens) / rate * float64(time.Second))
	return false, wait
}

// Budget tracks USD spend per tenant for the current calendar month (UTC).
// Spend is rebuilt on startup by replaying the audit log, so no database is
// needed for correctness across restarts.
type Budget struct {
	mu    sync.Mutex
	month string
	spend map[string]float64
	now   func() time.Time
}

func NewBudget() *Budget {
	return &Budget{spend: map[string]float64{}, now: time.Now}
}

func monthKey(t time.Time) string { return t.UTC().Format("2006-01") }

func (b *Budget) roll() {
	if m := monthKey(b.now()); m != b.month {
		b.month = m
		b.spend = map[string]float64{}
	}
}

// Exceeded reports whether the tenant has reached its limit (0 = unlimited).
func (b *Budget) Exceeded(tenant string, limitUSD float64) bool {
	if limitUSD <= 0 {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roll()
	return b.spend[tenant] >= limitUSD
}

func (b *Budget) Add(tenant string, usd float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roll()
	b.spend[tenant] += usd
}

// AddAt records historical spend (used during audit replay); entries from other
// months are ignored.
func (b *Budget) AddAt(tenant string, usd float64, at time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roll()
	if monthKey(at) == b.month {
		b.spend[tenant] += usd
	}
}

func (b *Budget) Spent(tenant string) float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roll()
	return b.spend[tenant]
}
