package pgwire

import (
	"context"
	"errors"
	"sync"
)

// Pool is a bounded pool of connections. Broken connections are discarded and
// replaced lazily, so a database restart heals without a gateway restart.
type Pool struct {
	cfg  Config
	dial Dialer
	sem  chan struct{}
	mu   sync.Mutex
	idle []*Conn
	done bool
}

func NewPool(cfg Config, dial Dialer, size int) *Pool {
	if size < 1 {
		size = 1
	}
	return &Pool{cfg: cfg, dial: dial, sem: make(chan struct{}, size)}
}

func (p *Pool) acquire(ctx context.Context) (*Conn, error) {
	select {
	case p.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	p.mu.Lock()
	if p.done {
		p.mu.Unlock()
		<-p.sem
		return nil, errors.New("pgwire: pool closed")
	}
	if n := len(p.idle); n > 0 {
		c := p.idle[n-1]
		p.idle = p.idle[:n-1]
		p.mu.Unlock()
		return c, nil
	}
	p.mu.Unlock()
	c, err := Connect(ctx, p.cfg, p.dial)
	if err != nil {
		<-p.sem
		return nil, err
	}
	return c, nil
}

func (p *Pool) release(c *Conn) {
	p.mu.Lock()
	if c.broken || p.done {
		p.mu.Unlock()
		_ = c.Close()
	} else {
		p.idle = append(p.idle, c)
		p.mu.Unlock()
	}
	<-p.sem
}

// Query runs a parameterized statement on a pooled connection.
func (p *Pool) Query(ctx context.Context, sql string, args ...*string) (*Result, error) {
	c, err := p.acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer p.release(c)
	return c.Query(ctx, sql, args...)
}

// Exec runs a static script on a pooled connection.
func (p *Pool) Exec(ctx context.Context, script string) error {
	c, err := p.acquire(ctx)
	if err != nil {
		return err
	}
	defer p.release(c)
	return c.Exec(ctx, script)
}

func (p *Pool) Close() {
	p.mu.Lock()
	p.done = true
	idle := p.idle
	p.idle = nil
	p.mu.Unlock()
	for _, c := range idle {
		_ = c.Close()
	}
}
