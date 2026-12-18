package limits

import (
	"context"
	"time"
)

// Usage is one billable gateway call.
type Usage struct {
	RequestID    string
	At           time.Time
	Tenant       string
	Model        string
	Upstream     string
	InputTokens  int
	OutputTokens int
	CostUSD      float64
}

// Ledger records spend and answers "is this tenant over budget?".
//
// MemoryLedger keeps spend per replica (simple, no dependencies). The Postgres
// ledger in internal/ledger shares one ledger across every replica so budgets
// are exact cluster-wide. Record must be idempotent on RequestID so that audit
// replay and retries never double-count.
type Ledger interface {
	Exceeded(ctx context.Context, tenant string, limitUSD float64) (bool, error)
	Record(ctx context.Context, u Usage) error
	Spent(ctx context.Context, tenant string) (float64, error)
}

// MemoryLedger adapts Budget to the Ledger interface.
// It does not deduplicate: replay runs before the gateway serves traffic and
// live request ids are unique, so tracking every id would only leak memory.
type MemoryLedger struct {
	b *Budget
}

func NewMemoryLedger() *MemoryLedger { return &MemoryLedger{b: NewBudget()} }

func (m *MemoryLedger) Exceeded(_ context.Context, tenant string, limitUSD float64) (bool, error) {
	return m.b.Exceeded(tenant, limitUSD), nil
}

func (m *MemoryLedger) Record(_ context.Context, u Usage) error {
	if u.At.IsZero() {
		m.b.Add(u.Tenant, u.CostUSD)
		return nil
	}
	m.b.AddAt(u.Tenant, u.CostUSD, u.At)
	return nil
}

func (m *MemoryLedger) Spent(_ context.Context, tenant string) (float64, error) {
	return m.b.Spent(tenant), nil
}
