package ledger

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/SnigdhaSrivastva/tenantgate/internal/limits"
	"github.com/SnigdhaSrivastva/tenantgate/internal/pgwire"
)

func pool(t *testing.T) *pgwire.Pool {
	t.Helper()
	dsn := os.Getenv("TENANTGATE_TEST_PG")
	if dsn == "" {
		t.Skip("TENANTGATE_TEST_PG not set")
	}
	cfg, err := pgwire.ParseURL(dsn)
	if err != nil {
		t.Fatal(err)
	}
	p := pgwire.NewPool(cfg, nil, 8)
	t.Cleanup(p.Close)
	return p
}

func uniqueTenant(t *testing.T) string {
	return fmt.Sprintf("t-%s-%d", t.Name(), time.Now().UnixNano())
}

// Two replicas share one Postgres ledger: the budget is enforced on combined
// spend, which the per-replica memory ledger cannot do.
func TestBudgetIsSharedAcrossReplicas(t *testing.T) {
	db := pool(t)
	ctx := context.Background()
	a, err := New(ctx, db, "replica-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := New(ctx, db, "replica-b", nil)
	tenant := uniqueTenant(t)

	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			l := a
			if i%2 == 1 {
				l = b
			}
			if err := l.Record(ctx, limits.Usage{RequestID: fmt.Sprintf("%s-%d", tenant, i), Tenant: tenant, Model: "m", CostUSD: 0.25}); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	for _, l := range []*Postgres{a, b} {
		spent, err := l.Spent(ctx, tenant)
		if err != nil || spent != 10 {
			t.Fatalf("each replica must see the combined $10, got %v (%v)", spent, err)
		}
	}
	if over, _ := a.Exceeded(ctx, tenant, 10); !over {
		t.Fatal("budget of $10 is exhausted cluster-wide")
	}
	if over, _ := b.Exceeded(ctx, tenant, 10.01); over {
		t.Fatal("$10.01 budget is not yet exhausted")
	}
}

func TestRecordIsIdempotent(t *testing.T) {
	db := pool(t)
	ctx := context.Background()
	l, _ := New(ctx, db, "r", nil)
	tenant := uniqueTenant(t)
	u := limits.Usage{RequestID: tenant + "-req", Tenant: tenant, Model: "m", CostUSD: 1.5, InputTokens: 10, OutputTokens: 5}
	for i := 0; i < 3; i++ { // client retry, backlog retry, audit replay
		if err := l.Record(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	if spent, _ := l.Spent(ctx, tenant); spent != 1.5 {
		t.Fatalf("replays must not double-count: spent %v", spent)
	}
	r, _ := db.Query(ctx, "SELECT count(*)::text FROM usage_events WHERE tenant = $1", &tenant)
	if *r.Rows[0][0] != "1" {
		t.Fatalf("want 1 usage event, got %s", *r.Rows[0][0])
	}
}

type flaky struct {
	querier
	down bool
}

func (f *flaky) Query(ctx context.Context, sql string, args ...*string) (*pgwire.Result, error) {
	if f.down {
		return nil, errors.New("connection refused")
	}
	return f.querier.Query(ctx, sql, args...)
}

func TestBacklogSurvivesOutage(t *testing.T) {
	db := pool(t)
	ctx := context.Background()
	f := &flaky{querier: db}
	l, err := New(ctx, f, "r", nil)
	if err != nil {
		t.Fatal(err)
	}
	tenant := uniqueTenant(t)
	f.down = true
	for i := 0; i < 3; i++ {
		if err := l.Record(ctx, limits.Usage{RequestID: fmt.Sprintf("%s-%d", tenant, i), Tenant: tenant, Model: "m", CostUSD: 2}); err == nil {
			t.Fatal("expected error while database is down")
		}
	}
	if q, _ := l.Backlog(); q != 3 {
		t.Fatalf("backlog = %d, want 3", q)
	}
	l.Flush(ctx) // still down: nothing lost
	if q, _ := l.Backlog(); q != 3 {
		t.Fatalf("failed flush must keep events, backlog = %d", q)
	}
	f.down = false
	l.Flush(ctx)
	if q, _ := l.Backlog(); q != 0 {
		t.Fatalf("backlog not drained: %d", q)
	}
	if spent, _ := l.Spent(ctx, tenant); spent != 6 {
		t.Fatalf("spent after recovery = %v, want 6", spent)
	}
}

// Regression: replicas starting at the same moment must not race on migration.
func TestConcurrentMigration(t *testing.T) {
	db := pool(t)
	ctx := context.Background()
	if err := db.Exec(ctx, "DROP TABLE IF EXISTS usage_events, tenant_spend"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := New(ctx, db, "r", nil); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent migration failed: %v", err)
	}
}
