// Package ledger is the shared, cross-replica spend ledger backed by Postgres.
//
// Every replica writes to the same tenant_spend row, so a tenant's monthly
// budget is enforced exactly across the whole cluster rather than per pod.
// Each call is also stored in usage_events for FinOps reporting.
//
// Writes are idempotent on request_id: the insert into usage_events and the
// increment of tenant_spend happen in one statement, and the increment only
// fires when the event is new. That makes three things safe: client retries,
// the in-memory retry backlog used while Postgres is unreachable, and
// replaying the local audit log into Postgres at startup.
package ledger

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/SnigdhaSrivastva/tenantgate/internal/limits"
	"github.com/SnigdhaSrivastva/tenantgate/internal/pgwire"
)

// The migration runs in one transaction under an advisory lock: replicas that
// start simultaneously would otherwise race on CREATE TABLE IF NOT EXISTS,
// which Postgres reports as a unique violation on pg_type.
const schema = `
BEGIN;
SELECT pg_advisory_xact_lock(727310);
CREATE TABLE IF NOT EXISTS tenant_spend (
    tenant     text          NOT NULL,
    month      char(7)       NOT NULL,
    spent_usd  numeric(20,8) NOT NULL DEFAULT 0,
    updated_at timestamptz   NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, month)
);
CREATE TABLE IF NOT EXISTS usage_events (
    id            bigserial     PRIMARY KEY,
    request_id    text          NOT NULL UNIQUE,
    at            timestamptz   NOT NULL,
    tenant        text          NOT NULL,
    model         text          NOT NULL,
    upstream      text,
    input_tokens  integer       NOT NULL,
    output_tokens integer       NOT NULL,
    cost_usd      numeric(20,8) NOT NULL,
    replica       text          NOT NULL
);
CREATE INDEX IF NOT EXISTS usage_events_tenant_at ON usage_events (tenant, at);
COMMIT;
`

const recordSQL = `
WITH ev AS (
    INSERT INTO usage_events (request_id, at, tenant, model, upstream, input_tokens, output_tokens, cost_usd, replica)
    VALUES ($1, $2::timestamptz, $3, $4, $5, $6::int, $7::int, $8::numeric, $9)
    ON CONFLICT (request_id) DO NOTHING
    RETURNING tenant, cost_usd
)
INSERT INTO tenant_spend (tenant, month, spent_usd)
SELECT tenant, $10, cost_usd FROM ev
ON CONFLICT (tenant, month)
DO UPDATE SET spent_usd = tenant_spend.spent_usd + EXCLUDED.spent_usd, updated_at = now()`

const spentSQL = `SELECT spent_usd::text FROM tenant_spend WHERE tenant = $1 AND month = $2`

// MaxBacklog bounds memory used for writes queued while Postgres is down.
const MaxBacklog = 10000

type querier interface {
	Query(ctx context.Context, sql string, args ...*string) (*pgwire.Result, error)
	Exec(ctx context.Context, script string) error
}

type Postgres struct {
	db      querier
	replica string
	log     *slog.Logger
	now     func() time.Time

	mu      sync.Mutex
	backlog []limits.Usage
	dropped int
}

// New migrates the schema and returns a ready ledger.
func New(ctx context.Context, db querier, replica string, log *slog.Logger) (*Postgres, error) {
	if log == nil {
		log = slog.Default()
	}
	if err := db.Exec(ctx, schema); err != nil {
		return nil, err
	}
	return &Postgres{db: db, replica: replica, log: log, now: time.Now}, nil
}

func month(t time.Time) string { return t.UTC().Format("2006-01") }

func (p *Postgres) Spent(ctx context.Context, tenant string) (float64, error) {
	r, err := p.db.Query(ctx, spentSQL, &tenant, pgwire.Str(month(p.now())))
	if err != nil {
		return 0, err
	}
	if len(r.Rows) == 0 || r.Rows[0][0] == nil {
		return 0, nil
	}
	return strconv.ParseFloat(*r.Rows[0][0], 64)
}

func (p *Postgres) Exceeded(ctx context.Context, tenant string, limitUSD float64) (bool, error) {
	if limitUSD <= 0 {
		return false, nil // unlimited tenants never touch the database
	}
	spent, err := p.Spent(ctx, tenant)
	if err != nil {
		return false, err
	}
	return spent >= limitUSD, nil
}

func (p *Postgres) write(ctx context.Context, u limits.Usage) error {
	if u.At.IsZero() {
		u.At = p.now()
	}
	var upstream *string
	if u.Upstream != "" {
		upstream = &u.Upstream
	}
	_, err := p.db.Query(ctx, recordSQL,
		&u.RequestID, pgwire.Str(u.At.UTC().Format(time.RFC3339Nano)), &u.Tenant, &u.Model, upstream,
		pgwire.Str(strconv.Itoa(u.InputTokens)), pgwire.Str(strconv.Itoa(u.OutputTokens)),
		pgwire.Str(strconv.FormatFloat(u.CostUSD, 'f', 8, 64)), &p.replica, pgwire.Str(month(u.At)))
	return err
}

// Record writes the event; if Postgres is unreachable the event is queued for
// retry (bounded) and the error is returned so callers can count it.
func (p *Postgres) Record(ctx context.Context, u limits.Usage) error {
	if u.RequestID == "" {
		return errors.New("ledger: usage needs a request id for idempotency")
	}
	if err := p.write(ctx, u); err != nil {
		p.enqueue(u)
		return err
	}
	return nil
}

func (p *Postgres) enqueue(u limits.Usage) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.backlog) >= MaxBacklog {
		p.dropped++ // still recoverable: the audit log is replayed at next start
		return
	}
	p.backlog = append(p.backlog, u)
}

// Backlog reports queued writes and writes dropped because the queue was full.
func (p *Postgres) Backlog() (queued, dropped int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.backlog), p.dropped
}

// Flush retries queued writes in order and stops at the first failure.
func (p *Postgres) Flush(ctx context.Context) {
	p.mu.Lock()
	pending := p.backlog
	p.backlog = nil
	p.mu.Unlock()
	for i, u := range pending {
		if err := p.write(ctx, u); err != nil {
			p.mu.Lock()
			p.backlog = append(pending[i:], p.backlog...)
			p.mu.Unlock()
			p.log.Warn("ledger flush paused", "remaining", len(pending)-i, "err", err)
			return
		}
	}
	if len(pending) > 0 {
		p.log.Info("ledger backlog flushed", "events", len(pending))
	}
}

// Run flushes the backlog periodically until ctx is cancelled.
func (p *Postgres) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			fctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			p.Flush(fctx)
			cancel()
		}
	}
}
