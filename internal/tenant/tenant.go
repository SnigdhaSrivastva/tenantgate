// Package tenant authenticates callers and enforces per-tenant model access.
package tenant

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"slices"
	"sync"

	"github.com/SnigdhaSrivastva/tenantgate/internal/config"
)

type Tenant struct {
	config.Tenant
	keyHashes [][]byte
}

// CanUse reports whether the tenant may call the given model.
func (t *Tenant) CanUse(model string) bool {
	return slices.Contains(t.AllowedModels, "*") || slices.Contains(t.AllowedModels, model)
}

// Registry is safe for concurrent use and can be swapped atomically on reload.
type Registry struct {
	mu      sync.RWMutex
	tenants []*Tenant
}

func NewRegistry(cfg []config.Tenant) *Registry {
	r := &Registry{}
	r.Replace(cfg)
	return r
}

// Replace installs a new tenant set (used for SIGHUP hot reload).
func (r *Registry) Replace(cfg []config.Tenant) {
	ts := make([]*Tenant, 0, len(cfg))
	for _, c := range cfg {
		t := &Tenant{Tenant: c}
		for _, h := range c.KeySHA256 {
			if b, err := hex.DecodeString(h); err == nil {
				t.keyHashes = append(t.keyHashes, b)
			}
		}
		ts = append(ts, t)
	}
	r.mu.Lock()
	r.tenants = ts
	r.mu.Unlock()
}

// Authenticate maps a raw API key to its tenant. It hashes the key and compares
// against every stored hash in constant time, so neither the key nor which
// tenant matched leaks through timing.
func (r *Registry) Authenticate(apiKey string) (*Tenant, bool) {
	if apiKey == "" {
		return nil, false
	}
	sum := sha256.Sum256([]byte(apiKey))
	r.mu.RLock()
	defer r.mu.RUnlock()
	var found *Tenant
	for _, t := range r.tenants {
		for _, h := range t.keyHashes {
			if subtle.ConstantTimeCompare(sum[:], h) == 1 && found == nil {
				found = t
			}
		}
	}
	return found, found != nil
}

func (r *Registry) Get(id string) (*Tenant, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, t := range r.tenants {
		if t.ID == id {
			return t, true
		}
	}
	return nil, false
}

// All returns a snapshot of every tenant.
func (r *Registry) All() []*Tenant {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]*Tenant(nil), r.tenants...)
}

// HashKey returns the hex SHA-256 of an API key, for writing into config.
func HashKey(key string) string {
	s := sha256.Sum256([]byte(key))
	return hex.EncodeToString(s[:])
}
