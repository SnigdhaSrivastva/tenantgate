// Command tenantgate runs the multi-tenant LLM gateway.
//
//	tenantgate serve                 # run the gateway (default)
//	tenantgate audit verify <file>   # check the audit log's hash chain
//	tenantgate hash-key <api-key>    # print the SHA-256 to put in config
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/SnigdhaSrivastva/tenantgate/internal/archive"
	"github.com/SnigdhaSrivastva/tenantgate/internal/audit"
	"github.com/SnigdhaSrivastva/tenantgate/internal/config"
	"github.com/SnigdhaSrivastva/tenantgate/internal/egress"
	"github.com/SnigdhaSrivastva/tenantgate/internal/gateway"
	"github.com/SnigdhaSrivastva/tenantgate/internal/ledger"
	"github.com/SnigdhaSrivastva/tenantgate/internal/limits"
	"github.com/SnigdhaSrivastva/tenantgate/internal/pgwire"
	"github.com/SnigdhaSrivastva/tenantgate/internal/router"
	"github.com/SnigdhaSrivastva/tenantgate/internal/tenant"
	"github.com/SnigdhaSrivastva/tenantgate/internal/trace"
)

var version = "dev" // set with -ldflags "-X main.version=..."

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	args := os.Args[1:]
	cmd := "serve"
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve()
	case "audit":
		switch {
		case len(args) == 2 && args[0] == "verify":
			err = verify(args[1], "")
		case len(args) == 4 && args[0] == "verify" && args[2] == "-checkpoint":
			err = verify(args[1], args[3])
		default:
			err = errors.New("usage: tenantgate audit verify <file> [-checkpoint <checkpoint.json>]")
		}
	case "hash-key":
		if len(args) != 1 {
			err = errors.New("usage: tenantgate hash-key <api-key>")
			break
		}
		fmt.Println(tenant.HashKey(args[0]))
	case "version":
		fmt.Println(version)
	default:
		err = fmt.Errorf("unknown command %q", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func verify(path, checkpointPath string) error {
	f, err := os.Open(filepath.Clean(path)) // #nosec G304 G703 -- the operator chooses which audit file to verify; reading it is the purpose of this command
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if checkpointPath == "" {
		res, err := audit.Verify(f)
		if err != nil {
			return fmt.Errorf("audit chain INVALID after %d good records: %w", res.Records, err)
		}
		fmt.Printf("audit chain OK: %d records verified\n", res.Records)
		return nil
	}
	b, err := os.ReadFile(filepath.Clean(checkpointPath)) // #nosec G304 G703 -- operator-chosen checkpoint file
	if err != nil {
		return err
	}
	var cp archive.Checkpoint
	if err := json.Unmarshal(b, &cp); err != nil {
		return fmt.Errorf("checkpoint: %w", err)
	}
	res, err := audit.VerifyCheckpoint(f, cp.Seq, cp.Hash)
	if err != nil {
		return fmt.Errorf("audit chain INVALID against checkpoint seq %d: %w", cp.Seq, err)
	}
	fmt.Printf("audit chain OK: %d records verified; matches anchored checkpoint seq %d (%s)\n", res.Records, cp.Seq, cp.Time.Format(time.RFC3339))
	return nil
}

func serve() error {
	level := slog.LevelInfo
	if env("TENANTGATE_LOG_LEVEL", "info") == "debug" {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)

	cfgPath := env("TENANTGATE_CONFIG", "config.json")
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}

	guard := egress.Guard{AirGapped: env("TENANTGATE_AIRGAPPED", "false") == "true"}
	for _, c := range strings.Split(os.Getenv("TENANTGATE_EGRESS_ALLOW_CIDRS"), ",") {
		if c = strings.TrimSpace(c); c != "" {
			p, err := netip.ParsePrefix(c)
			if err != nil {
				return fmt.Errorf("TENANTGATE_EGRESS_ALLOW_CIDRS: %w", err)
			}
			guard.Allowed = append(guard.Allowed, p)
		}
	}
	transport := &http.Transport{
		DialContext:         guard.DialContext,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     90 * time.Second,
		Proxy:               nil, // never route through an ambient proxy: egress is explicit
	}
	client := &http.Client{Transport: transport}

	auditPath := env("TENANTGATE_AUDIT_LOG", "audit.log")
	thisMonth := time.Now().UTC().Format("2006-01")
	var replay []limits.Usage
	al, err := audit.Open(auditPath, func(r audit.Record) {
		if r.CostUSD > 0 && r.Time.UTC().Format("2006-01") == thisMonth {
			replay = append(replay, limits.Usage{RequestID: r.RequestID, At: r.Time, Tenant: r.Tenant, Model: r.Model,
				Upstream: r.Upstream, InputTokens: r.InputTokens, OutputTokens: r.OutputTokens, CostUSD: r.CostUSD})
		}
	})
	if err != nil {
		return err
	}
	defer func() {
		if err := al.Close(); err != nil {
			log.Error("closing audit log", "err", err)
		}
	}()

	tracer := trace.NewExporter(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"), env("OTEL_SERVICE_NAME", "tenantgate"), client)
	defer tracer.Shutdown()

	bg, stopBG := context.WithCancel(context.Background())
	defer stopBG()

	// Ledger: shared Postgres (exact cluster-wide budgets) or per-replica memory.
	var ledgerImpl limits.Ledger = limits.NewMemoryLedger()
	ledgerKind := "memory"
	if dsn := os.Getenv("TENANTGATE_LEDGER_URL"); dsn != "" {
		pgcfg, err := pgwire.ParseURL(dsn)
		if err != nil {
			return err
		}
		pool := pgwire.NewPool(pgcfg, guard.DialContext, 8) // ledger traffic obeys the egress guard too
		defer pool.Close()
		mctx, cancel := context.WithTimeout(bg, 30*time.Second)
		pg, err := ledger.New(mctx, pool, replicaName(), log)
		cancel()
		if err != nil {
			return fmt.Errorf("ledger: %w", err)
		}
		go pg.Run(bg, 5*time.Second)
		ledgerImpl, ledgerKind = pg, "postgres"
	}
	// Replay this month's audited spend. Postgres writes are idempotent on
	// request id, so this also backfills anything missed during an outage.
	rctx, rcancel := context.WithTimeout(bg, 60*time.Second)
	for _, u := range replay {
		if err := ledgerImpl.Record(rctx, u); err != nil {
			log.Warn("audit replay into ledger incomplete; queued for retry", "err", err)
			break
		}
	}
	rcancel()

	tenants := tenant.NewRegistry(cfg.Tenants)
	g := &gateway.Gateway{
		Tenants: tenants, Router: router.New(cfg.Upstreams), Pricing: cfg.Pricing,
		Rate: limits.NewRateLimiter(), Ledger: ledgerImpl, Audit: al, Tracer: tracer,
		LedgerFailOpen: env("TENANTGATE_LEDGER_FAIL_OPEN", "false") == "true",
		Client:         client, Log: log,
	}
	g.Init()

	// Optional: ship audit segments + checkpoints to S3-compatible storage.
	archiveErrs := g.Metrics.Counter("tenantgate_archive_errors_total", "Failed audit archive syncs to object storage.")
	archiveDone := make(chan struct{})
	if bucket := os.Getenv("TENANTGATE_ARCHIVE_BUCKET"); bucket != "" {
		every, err := time.ParseDuration(env("TENANTGATE_ARCHIVE_INTERVAL", "5m"))
		if err != nil {
			return fmt.Errorf("TENANTGATE_ARCHIVE_INTERVAL: %w", err)
		}
		region := env("AWS_REGION", "us-east-1")
		arch := &archive.Archiver{
			Store: &archive.S3{Endpoint: env("TENANTGATE_ARCHIVE_ENDPOINT", "https://s3."+region+".amazonaws.com"),
				Bucket: bucket, Region: region, PathStyle: env("TENANTGATE_ARCHIVE_PATH_STYLE", "false") == "true",
				Creds: archive.DefaultCredentials(client, region), Client: client},
			Path: auditPath, Prefix: env("TENANTGATE_ARCHIVE_PREFIX", "audit"), Replica: replicaName(), Log: log,
		}
		go func() {
			defer close(archiveDone)
			arch.Run(bg, every, func(error) { archiveErrs.Inc() })
		}()
		log.Info("audit archiving enabled", "bucket", bucket, "interval", every.String())
	} else {
		close(archiveDone)
	}
	defer func() { stopBG(); <-archiveDone }() // final archive sync on shutdown

	api := &http.Server{Addr: env("TENANTGATE_LISTEN", ":8080"), Handler: g.Handler(),
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
	admin := &http.Server{Addr: env("TENANTGATE_ADMIN_LISTEN", ":9090"), Handler: g.AdminHandler(),
		ReadHeaderTimeout: 5 * time.Second}

	log.Info("tenantgate starting", "version", version, "api", api.Addr, "admin", admin.Addr,
		"tenants", len(cfg.Tenants), "upstreams", len(cfg.Upstreams), "airgapped", guard.AirGapped,
		"ledger", ledgerKind, "audit_spend_replayed", len(replay))

	errc := make(chan error, 2)
	go func() { errc <- api.ListenAndServe() }()
	go func() { errc <- admin.ListenAndServe() }()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	for {
		select {
		case err := <-errc:
			if !errors.Is(err, http.ErrServerClosed) {
				return err
			}
		case s := <-sig:
			if s == syscall.SIGHUP { // rotate keys / add tenants without a restart
				if c, err := config.Load(cfgPath); err != nil {
					log.Error("reload failed, keeping old tenants", "err", err)
				} else {
					tenants.Replace(c.Tenants)
					log.Info("tenants reloaded", "tenants", len(c.Tenants))
				}
				continue
			}
			log.Info("shutting down", "signal", s.String())
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			// Drain in-flight requests before the pod is removed.
			return errors.Join(api.Shutdown(ctx), admin.Shutdown(ctx))
		}
	}
}

// replicaName identifies this pod in usage_events (StatefulSet pods have stable names).
func replicaName() string {
	if r := os.Getenv("TENANTGATE_REPLICA"); r != "" {
		return r
	}
	if h, err := os.Hostname(); err == nil {
		return h
	}
	return "unknown"
}
