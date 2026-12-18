// Package router picks an upstream model server for each request and fails
// over between upstreams, with a per-upstream circuit breaker.
package router

import (
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/SnigdhaSrivastva/tenantgate/internal/config"
)

type Upstream struct {
	config.Upstream
	breaker *breaker
}

func (u *Upstream) Timeout() time.Duration {
	if u.TimeoutMS <= 0 {
		return 60 * time.Second
	}
	return time.Duration(u.TimeoutMS) * time.Millisecond
}

func (u *Upstream) Available() bool { return u.breaker.allow() }
func (u *Upstream) Success()        { u.breaker.record(true) }
func (u *Upstream) Failure()        { u.breaker.record(false) }
func (u *Upstream) State() string   { return u.breaker.state() }

type Router struct {
	upstreams []*Upstream
}

// Breaker settings: open after Threshold consecutive failures, then allow a
// single probe after Cooldown (half-open).
var (
	Threshold = 3
	Cooldown  = 15 * time.Second
)

func New(cfg []config.Upstream) *Router {
	r := &Router{}
	for _, c := range cfg {
		r.upstreams = append(r.upstreams, &Upstream{Upstream: c, breaker: &breaker{now: time.Now}})
	}
	sort.SliceStable(r.upstreams, func(i, j int) bool { return r.upstreams[i].Priority < r.upstreams[j].Priority })
	return r
}

// Candidates returns healthy upstreams serving model, in priority order.
// If every candidate's breaker is open it returns them anyway (fail-open on
// total outage beats refusing all traffic when the breaker may be stale).
func (r *Router) Candidates(model string) []*Upstream {
	var all, healthy []*Upstream
	for _, u := range r.upstreams {
		if slices.Contains(u.Models, model) {
			all = append(all, u)
			if u.Available() {
				healthy = append(healthy, u)
			}
		}
	}
	if len(healthy) == 0 {
		return all
	}
	return healthy
}

// Models lists every routable model name.
func (r *Router) Models() []string {
	set := map[string]bool{}
	for _, u := range r.upstreams {
		for _, m := range u.Models {
			set[m] = true
		}
	}
	out := make([]string, 0, len(set))
	for m := range set {
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}

func (r *Router) All() []*Upstream { return r.upstreams }

type breaker struct {
	mu        sync.Mutex
	failures  int
	openUntil time.Time
	probing   bool
	now       func() time.Time
}

func (b *breaker) allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.failures < Threshold {
		return true
	}
	if b.now().After(b.openUntil) && !b.probing {
		b.probing = true // half-open: let exactly one request through
		return true
	}
	return false
}

func (b *breaker) record(ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.probing = false
	if ok {
		b.failures = 0
		return
	}
	b.failures++
	if b.failures >= Threshold {
		b.openUntil = b.now().Add(Cooldown)
	}
}

func (b *breaker) state() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.failures < Threshold:
		return "closed"
	case b.now().After(b.openUntil):
		return "half_open"
	default:
		return "open"
	}
}
