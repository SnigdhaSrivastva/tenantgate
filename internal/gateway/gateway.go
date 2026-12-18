// Package gateway is the HTTP front door: an OpenAI-compatible API that
// authenticates tenants, enforces quotas and budgets, routes to upstream model
// servers with failover, and records metrics, traces and an audit trail.
package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/SnigdhaSrivastva/tenantgate/internal/audit"
	"github.com/SnigdhaSrivastva/tenantgate/internal/config"
	"github.com/SnigdhaSrivastva/tenantgate/internal/limits"
	"github.com/SnigdhaSrivastva/tenantgate/internal/metrics"
	"github.com/SnigdhaSrivastva/tenantgate/internal/router"
	"github.com/SnigdhaSrivastva/tenantgate/internal/tenant"
	"github.com/SnigdhaSrivastva/tenantgate/internal/trace"
)

const (
	maxRequestBody  = 4 << 20
	maxResponseBody = 16 << 20
)

type Gateway struct {
	Tenants *tenant.Registry
	Router  *router.Router
	Pricing map[string]config.Price
	Rate    *limits.RateLimiter
	Ledger  limits.Ledger
	// LedgerFailOpen lets budget-capped tenants through when the ledger is
	// unreachable. Default false: fail closed so a database outage can never
	// turn into unbounded spend.
	LedgerFailOpen bool
	Audit          *audit.Logger
	Tracer         *trace.Exporter
	Client         *http.Client // its transport carries the egress guard
	Log            *slog.Logger
	Getenv         func(string) string

	Metrics *metrics.Registry
	m       struct {
		requests, tokens, cost, upstreamFail, auditErr, ledgerErr metrics.Vec
		latency, budgetLeft, breakerOpen                          metrics.Vec
	}
}

func (g *Gateway) Init() {
	if g.Getenv == nil {
		g.Getenv = os.Getenv
	}
	if g.Log == nil {
		g.Log = slog.Default()
	}
	r := metrics.NewRegistry()
	g.Metrics = r
	g.m.requests = r.Counter("tenantgate_requests_total", "Requests by tenant, model and outcome.", "tenant", "model", "outcome")
	g.m.tokens = r.Counter("tenantgate_tokens_total", "Tokens processed by tenant, model and direction.", "tenant", "model", "direction")
	g.m.cost = r.Counter("tenantgate_cost_usd_total", "Model spend in USD by tenant and model.", "tenant", "model")
	g.m.latency = r.Histogram("tenantgate_request_duration_seconds", "End-to-end request latency.",
		[]float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60}, "model", "upstream")
	g.m.upstreamFail = r.Counter("tenantgate_upstream_failures_total", "Failed upstream attempts (triggers failover).", "upstream")
	g.m.budgetLeft = r.Gauge("tenantgate_budget_remaining_usd", "Remaining monthly budget per tenant.", "tenant")
	g.m.breakerOpen = r.Gauge("tenantgate_upstream_breaker_open", "1 if the upstream circuit breaker is open.", "upstream")
	g.m.auditErr = r.Counter("tenantgate_audit_write_errors_total", "Audit records that failed to persist.")
	g.m.ledgerErr = r.Counter("tenantgate_ledger_errors_total", "Ledger reads or writes that failed.", "op")
}

// Handler serves the public API.
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/chat/completions", g.chat)
	mux.HandleFunc("GET /v1/models", g.models)
	mux.HandleFunc("GET /v1/usage", g.usage)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	return mux
}

// AdminHandler serves metrics and readiness on a separate, cluster-internal port.
func (g *Gateway) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		for _, u := range g.Router.All() {
			v := 0.0
			if u.State() == "open" {
				v = 1
			}
			g.m.breakerOpen.Set(v, u.Name)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		for _, t := range g.Tenants.All() {
			if t.MonthlyBudgetUSD <= 0 {
				continue
			}
			if spent, err := g.Ledger.Spent(ctx, t.ID); err == nil {
				g.m.budgetLeft.Set(max(0, t.MonthlyBudgetUSD-spent), t.ID)
			}
		}
		cancel()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		if _, err := g.Metrics.WriteTo(w); err != nil {
			g.Log.Debug("metrics scrape aborted", "err", err)
		}
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		states := map[string]string{}
		ready := false
		for _, u := range g.Router.All() {
			states[u.Name] = u.State()
			ready = ready || u.State() != "open"
		}
		if !ready {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		writeJSON(w, 0, map[string]any{"ready": ready, "upstreams": states})
	})
	return mux
}

func newRequestID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	if status != 0 {
		w.WriteHeader(status)
	}
	_ = json.NewEncoder(w).Encode(v) // client disconnects are not actionable
}

func apiError(w http.ResponseWriter, status int, typ, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"type": typ, "message": msg}})
}

func (g *Gateway) authenticate(r *http.Request) (*tenant.Tenant, bool) {
	key, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return nil, false
	}
	return g.Tenants.Authenticate(strings.TrimSpace(key))
}

type usageInfo struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
}

func (g *Gateway) price(model string, u usageInfo) float64 {
	p := g.Pricing[model]
	c := float64(u.PromptTokens)/1000*p.InputPer1K + float64(u.CompletionTokens)/1000*p.OutputPer1K
	return math.Round(c*1e8) / 1e8
}

func (g *Gateway) chat(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	reqID := newRequestID()
	w.Header().Set("X-Request-ID", reqID)
	ctx, span := g.Tracer.Start(r.Context(), "POST /v1/chat/completions", r.Header.Get("traceparent"))
	defer span.Finish()
	rec := audit.Record{RequestID: reqID, TraceID: span.TraceID}
	log := g.Log.With("request_id", reqID, "trace_id", span.TraceID)

	finish := func(status int, outcome string) {
		rec.Status, rec.Outcome = status, outcome
		rec.LatencyMS = time.Since(start).Milliseconds()
		span.Set("http.status_code", status)
		span.Set("tenantgate.outcome", outcome)
		g.m.requests.Inc(rec.Tenant, rec.Model, outcome)
		if rec.Tenant == "" { // unauthenticated noise is metered but not audited per-tenant
			return
		}
		if _, err := g.Audit.Append(rec); err != nil {
			g.m.auditErr.Inc()
			log.Error("audit write failed", "err", err)
		}
		log.Info("request", "tenant", rec.Tenant, "model", rec.Model, "upstream", rec.Upstream,
			"status", status, "outcome", outcome, "input_tokens", rec.InputTokens,
			"output_tokens", rec.OutputTokens, "cost_usd", rec.CostUSD, "latency_ms", rec.LatencyMS)
	}

	t, ok := g.authenticate(r)
	if !ok {
		apiError(w, http.StatusUnauthorized, "invalid_api_key", "missing or invalid API key")
		finish(http.StatusUnauthorized, "unauthorized")
		return
	}
	rec.Tenant = t.ID
	span.Set("tenant.id", t.ID)

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBody))
	var req struct {
		Model  string `json:"model"`
		Stream bool   `json:"stream"`
	}
	if err == nil {
		err = json.Unmarshal(body, &req)
	}
	if err != nil || req.Model == "" {
		apiError(w, http.StatusBadRequest, "invalid_request", "body must be JSON with a model field")
		finish(http.StatusBadRequest, "bad_request")
		return
	}
	rec.Model = req.Model
	span.Set("gen_ai.request.model", req.Model)

	if !t.CanUse(req.Model) {
		apiError(w, http.StatusForbidden, "model_not_allowed", fmt.Sprintf("tenant %s may not use %s", t.ID, req.Model))
		finish(http.StatusForbidden, "forbidden")
		return
	}
	if ok, wait := g.Rate.Allow(t.ID, t.RequestsPerMin); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		apiError(w, http.StatusTooManyRequests, "rate_limited", "tenant request rate exceeded")
		finish(http.StatusTooManyRequests, "rate_limited")
		return
	}
	over, err := g.Ledger.Exceeded(ctx, t.ID, t.MonthlyBudgetUSD)
	if err != nil {
		g.m.ledgerErr.Inc("read")
		log.Error("ledger unavailable", "err", err, "fail_open", g.LedgerFailOpen)
		if !g.LedgerFailOpen {
			apiError(w, http.StatusServiceUnavailable, "ledger_unavailable", "budget ledger temporarily unavailable; retry shortly")
			finish(http.StatusServiceUnavailable, "ledger_unavailable")
			return
		}
	}
	if over {
		apiError(w, http.StatusPaymentRequired, "budget_exceeded", "tenant monthly budget exhausted")
		finish(http.StatusPaymentRequired, "budget_exceeded")
		return
	}

	cands := g.Router.Candidates(req.Model)
	if len(cands) == 0 {
		apiError(w, http.StatusNotFound, "model_not_found", "no upstream serves "+req.Model)
		finish(http.StatusNotFound, "model_not_found")
		return
	}

	var lastErr error
	for _, u := range cands {
		usage, status, err := g.forward(ctx, w, u, body, req.Stream, t.ID)
		if err == nil {
			u.Success()
			rec.Upstream = u.Name
			rec.InputTokens, rec.OutputTokens = usage.PromptTokens, usage.CompletionTokens
			rec.CostUSD = g.price(req.Model, usage)
			lctx, lcancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			if err := g.Ledger.Record(lctx, limits.Usage{RequestID: reqID, At: time.Now().UTC(), Tenant: t.ID,
				Model: req.Model, Upstream: u.Name, InputTokens: usage.PromptTokens,
				OutputTokens: usage.CompletionTokens, CostUSD: rec.CostUSD}); err != nil {
				g.m.ledgerErr.Inc("write") // queued for retry by the ledger; audit log remains the source of truth
				log.Warn("ledger write failed", "err", err)
			}
			lcancel()
			g.m.tokens.Add(float64(usage.PromptTokens), t.ID, req.Model, "input")
			g.m.tokens.Add(float64(usage.CompletionTokens), t.ID, req.Model, "output")
			g.m.cost.Add(rec.CostUSD, t.ID, req.Model)
			g.m.latency.Observe(time.Since(start).Seconds(), req.Model, u.Name)
			outcome := "ok"
			if status >= 400 {
				outcome = "client_error" // upstream 4xx is the caller's problem; relayed, not failed over
			}
			finish(status, outcome)
			return
		}
		var committed errCommitted
		if errors.As(err, &committed) {
			// Response bytes already reached the client (mid-stream failure); we cannot fail over.
			u.Failure()
			g.m.upstreamFail.Inc(u.Name)
			rec.Upstream = u.Name
			span.Fail(err)
			finish(http.StatusBadGateway, "upstream_error")
			return
		}
		u.Failure()
		g.m.upstreamFail.Inc(u.Name)
		log.Warn("upstream attempt failed, failing over", "upstream", u.Name, "err", err)
		lastErr = err
	}
	span.Fail(lastErr)
	apiError(w, http.StatusBadGateway, "upstream_unavailable", "all upstreams failed")
	finish(http.StatusBadGateway, "upstream_error")
}

type errCommitted struct{ error }

// forward sends the request to one upstream. A returned error that is not
// errCommitted means nothing was written to w and the caller may try another.
func (g *Gateway) forward(ctx context.Context, w http.ResponseWriter, u *router.Upstream, body []byte, stream bool, tenantID string) (usageInfo, int, error) {
	ctx, span := g.Tracer.Start(ctx, "upstream "+u.Name, "")
	defer span.Finish()
	span.Set("upstream.name", u.Name)
	ctx, cancel := context.WithTimeout(ctx, u.Timeout())
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(u.BaseURL, "/")+"/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		return usageInfo{}, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("traceparent", span.Traceparent())
	req.Header.Set("X-Tenantgate-Tenant", tenantID) // upstream-side attribution; caller's key is never forwarded
	if u.APIKeyEnv != "" {
		if k := g.Getenv(u.APIKeyEnv); k != "" {
			req.Header.Set("Authorization", "Bearer "+k)
		}
	}
	resp, err := g.Client.Do(req)
	if err != nil {
		span.Fail(err)
		return usageInfo{}, 0, err
	}
	defer resp.Body.Close()
	span.Set("http.status_code", resp.StatusCode)
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		err := fmt.Errorf("upstream %s returned %d", u.Name, resp.StatusCode)
		span.Fail(err)
		return usageInfo{}, 0, err
	}

	for _, h := range []string{"Content-Type", "Cache-Control"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.Header().Set("X-Tenantgate-Upstream", u.Name)

	if !stream {
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
		if err != nil {
			return usageInfo{}, 0, err // nothing written yet, safe to fail over
		}
		var parsed struct {
			Usage usageInfo `json:"usage"`
		}
		_ = json.Unmarshal(data, &parsed)
		w.WriteHeader(resp.StatusCode)
		// A write error here means the client hung up; the upstream did its job and
		// the tokens were consumed, so the request is still billed and audited.
		_, _ = w.Write(data)
		return parsed.Usage, resp.StatusCode, nil
	}

	// Streaming (SSE): relay line by line, flushing each event, and pick up the
	// usage block that OpenAI-compatible servers send in the final chunk.
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	var usage usageInfo
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if payload, ok := bytes.CutPrefix(line, []byte("data: ")); ok && bytes.Contains(payload, []byte(`"usage"`)) {
			var chunk struct {
				Usage *usageInfo `json:"usage"`
			}
			if json.Unmarshal(payload, &chunk) == nil && chunk.Usage != nil {
				usage = *chunk.Usage
			}
		}
		out := make([]byte, 0, len(line)+1)
		if _, err := w.Write(append(append(out, line...), '\n')); err != nil {
			return usage, resp.StatusCode, nil // client hung up mid-stream: not an upstream fault
		}
		if flusher != nil {
			flusher.Flush()
		}
	}
	if err := sc.Err(); err != nil {
		return usage, resp.StatusCode, errCommitted{err}
	}
	return usage, resp.StatusCode, nil
}

func (g *Gateway) models(w http.ResponseWriter, r *http.Request) {
	t, ok := g.authenticate(r)
	if !ok {
		apiError(w, http.StatusUnauthorized, "invalid_api_key", "missing or invalid API key")
		return
	}
	data := []map[string]string{}
	for _, m := range g.Router.Models() {
		if t.CanUse(m) {
			data = append(data, map[string]string{"id": m, "object": "model", "owned_by": "tenantgate"})
		}
	}
	writeJSON(w, 0, map[string]any{"object": "list", "data": data})
}

// usage lets a tenant see its own month-to-date spend (FinOps self-service).
func (g *Gateway) usage(w http.ResponseWriter, r *http.Request) {
	t, ok := g.authenticate(r)
	if !ok {
		apiError(w, http.StatusUnauthorized, "invalid_api_key", "missing or invalid API key")
		return
	}
	raw, err := g.Ledger.Spent(r.Context(), t.ID)
	if err != nil {
		g.m.ledgerErr.Inc("read")
		apiError(w, http.StatusServiceUnavailable, "ledger_unavailable", "usage temporarily unavailable")
		return
	}
	spent := math.Round(raw*1e6) / 1e6
	resp := map[string]any{"tenant": t.ID, "month": time.Now().UTC().Format("2006-01"), "spent_usd": spent}
	if t.MonthlyBudgetUSD > 0 {
		resp["budget_usd"] = t.MonthlyBudgetUSD
		resp["remaining_usd"] = math.Round(max(0, t.MonthlyBudgetUSD-spent)*1e6) / 1e6
	}
	writeJSON(w, 0, resp)
}
