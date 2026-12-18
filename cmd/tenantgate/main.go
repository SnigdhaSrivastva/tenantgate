// Command tenantgate runs the multi-tenant LLM gateway.
//
//	tenantgate serve                 # run the gateway (default)
//	tenantgate audit verify <file>   # check the audit log's hash chain
//	tenantgate hash-key <api-key>    # print the SHA-256 to put in config
package main

import (
	"context"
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

	"github.com/SnigdhaSrivastva/tenantgate/internal/audit"
	"github.com/SnigdhaSrivastva/tenantgate/internal/config"
	"github.com/SnigdhaSrivastva/tenantgate/internal/egress"
	"github.com/SnigdhaSrivastva/tenantgate/internal/gateway"
	"github.com/SnigdhaSrivastva/tenantgate/internal/limits"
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
		if len(args) != 2 || args[0] != "verify" {
			err = errors.New("usage: tenantgate audit verify <file>")
			break
		}
		err = verify(args[1])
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

func verify(path string) error {
	f, err := os.Open(filepath.Clean(path)) // #nosec G304 G703 -- the operator chooses which audit file to verify; reading it is the purpose of this command
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	res, err := audit.Verify(f)
	if err != nil {
		return fmt.Errorf("audit chain INVALID after %d good records: %w", res.Records, err)
	}
	fmt.Printf("audit chain OK: %d records verified\n", res.Records)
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

	budget := limits.NewBudget()
	auditPath := env("TENANTGATE_AUDIT_LOG", "audit.log")
	replayed := 0
	al, err := audit.Open(auditPath, func(r audit.Record) {
		budget.AddAt(r.Tenant, r.CostUSD, r.Time)
		replayed++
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

	tenants := tenant.NewRegistry(cfg.Tenants)
	g := &gateway.Gateway{
		Tenants: tenants, Router: router.New(cfg.Upstreams), Pricing: cfg.Pricing,
		Rate: limits.NewRateLimiter(), Budget: budget, Audit: al, Tracer: tracer,
		Client: client, Log: log,
	}
	g.Init()

	api := &http.Server{Addr: env("TENANTGATE_LISTEN", ":8080"), Handler: g.Handler(),
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
	admin := &http.Server{Addr: env("TENANTGATE_ADMIN_LISTEN", ":9090"), Handler: g.AdminHandler(),
		ReadHeaderTimeout: 5 * time.Second}

	log.Info("tenantgate starting", "version", version, "api", api.Addr, "admin", admin.Addr,
		"tenants", len(cfg.Tenants), "upstreams", len(cfg.Upstreams), "airgapped", guard.AirGapped,
		"audit_records_replayed", replayed)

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
