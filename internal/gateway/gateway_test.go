package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/SnigdhaSrivastva/tenantgate/internal/audit"
	"github.com/SnigdhaSrivastva/tenantgate/internal/config"
	"github.com/SnigdhaSrivastva/tenantgate/internal/egress"
	"github.com/SnigdhaSrivastva/tenantgate/internal/limits"
	"github.com/SnigdhaSrivastva/tenantgate/internal/router"
	"github.com/SnigdhaSrivastva/tenantgate/internal/tenant"
)

// fakeLLM is an OpenAI-compatible upstream; status lets a test force failures.
func fakeLLM(t *testing.T, status *atomic.Int32, hits *atomic.Int32, gotAuth *atomic.Value) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if gotAuth != nil {
			gotAuth.Store(r.Header.Get("Authorization"))
		}
		if s := status.Load(); s != 0 {
			w.WriteHeader(int(s))
			return
		}
		var req struct {
			Stream bool `json:"stream"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		if req.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n")
			fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":50}}\n\ndata: [DONE]\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"content":"hi"}}],"usage":{"prompt_tokens":1000,"completion_tokens":500}}`)
	}))
}

type harness struct {
	gw                         *Gateway
	srv                        *httptest.Server
	auditPath                  string
	pStatus, pHits, bHits, bSt atomic.Int32
	pAuth                      atomic.Value
}

func newHarness(t *testing.T, budget float64, rpm int) *harness {
	h := &harness{}
	primary := fakeLLM(t, &h.pStatus, &h.pHits, &h.pAuth)
	backup := fakeLLM(t, &h.bSt, &h.bHits, nil)
	t.Cleanup(primary.Close)
	t.Cleanup(backup.Close)

	h.auditPath = filepath.Join(t.TempDir(), "audit.log")
	al, err := audit.Open(h.auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { al.Close() })

	h.gw = &Gateway{
		Tenants: tenant.NewRegistry([]config.Tenant{
			{ID: "acme", KeySHA256: []string{tenant.HashKey("sk-acme")}, AllowedModels: []string{"llama-3-8b"},
				RequestsPerMin: rpm, MonthlyBudgetUSD: budget},
			{ID: "globex", KeySHA256: []string{tenant.HashKey("sk-globex")}, AllowedModels: []string{"*"}},
		}),
		Router: router.New([]config.Upstream{
			{Name: "primary", BaseURL: primary.URL, Models: []string{"llama-3-8b", "gpt-4o"}, Priority: 1, APIKeyEnv: "PRIMARY_KEY"},
			{Name: "backup", BaseURL: backup.URL, Models: []string{"llama-3-8b"}, Priority: 2},
		}),
		Pricing: map[string]config.Price{"llama-3-8b": {InputPer1K: 0.002, OutputPer1K: 0.004}},
		Rate:    limits.NewRateLimiter(),
		Ledger:  limits.NewMemoryLedger(),
		Audit:   al,
		Client:  &http.Client{Transport: &http.Transport{DialContext: egress.Guard{}.DialContext}},
		Getenv:  func(k string) string { return map[string]string{"PRIMARY_KEY": "upstream-secret"}[k] },
	}
	h.gw.Init()
	h.srv = httptest.NewServer(h.gw.Handler())
	t.Cleanup(h.srv.Close)
	return h
}

func (h *harness) chat(t *testing.T, key, model string, stream bool) (*http.Response, string) {
	body := fmt.Sprintf(`{"model":%q,"stream":%v,"messages":[{"role":"user","content":"hello"}]}`, model, stream)
	req, _ := http.NewRequest("POST", h.srv.URL+"/v1/chat/completions", strings.NewReader(body))
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func TestHappyPathCostAuditAndKeyIsolation(t *testing.T) {
	h := newHarness(t, 0, 0)
	resp, _ := h.chat(t, "sk-acme", "llama-3-8b", false)
	if resp.StatusCode != 200 || resp.Header.Get("X-Tenantgate-Upstream") != "primary" {
		t.Fatalf("status=%d upstream=%s", resp.StatusCode, resp.Header.Get("X-Tenantgate-Upstream"))
	}
	// 1000 in * 0.002/1k + 500 out * 0.004/1k = 0.004
	if got := spent(h.gw, "acme"); got != 0.004 {
		t.Fatalf("spend = %v, want 0.004", got)
	}
	if a := h.pAuth.Load(); a != "Bearer upstream-secret" {
		t.Fatalf("upstream got Authorization %q; tenant key must never be forwarded", a)
	}
	f, _ := os.Open(h.auditPath)
	defer f.Close()
	if res, err := audit.Verify(f); err != nil || res.Records != 1 {
		t.Fatalf("audit records=%d err=%v", res.Records, err)
	}
	var sb strings.Builder
	h.gw.Metrics.WriteTo(&sb)
	if !strings.Contains(sb.String(), `tenantgate_cost_usd_total{tenant="acme",model="llama-3-8b"} 0.004`) {
		t.Fatalf("cost metric missing:\n%s", sb.String())
	}
}

func TestAuthAndModelIsolation(t *testing.T) {
	h := newHarness(t, 0, 0)
	if r, _ := h.chat(t, "", "llama-3-8b", false); r.StatusCode != 401 {
		t.Fatalf("no key: %d", r.StatusCode)
	}
	if r, _ := h.chat(t, "sk-wrong", "llama-3-8b", false); r.StatusCode != 401 {
		t.Fatalf("bad key: %d", r.StatusCode)
	}
	if r, _ := h.chat(t, "sk-acme", "gpt-4o", false); r.StatusCode != 403 {
		t.Fatalf("acme must not reach gpt-4o: %d", r.StatusCode)
	}
	if r, _ := h.chat(t, "sk-globex", "gpt-4o", false); r.StatusCode != 200 {
		t.Fatalf("globex wildcard: %d", r.StatusCode)
	}
	req, _ := http.NewRequest("GET", h.srv.URL+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer sk-acme")
	resp, _ := http.DefaultClient.Do(req)
	b, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(b), "gpt-4o") {
		t.Fatal("model list leaked a model acme cannot use")
	}
}

func TestRateLimitAndBudget(t *testing.T) {
	h := newHarness(t, 0, 2)
	h.chat(t, "sk-acme", "llama-3-8b", false)
	h.chat(t, "sk-acme", "llama-3-8b", false)
	r, _ := h.chat(t, "sk-acme", "llama-3-8b", false)
	if r.StatusCode != 429 || r.Header.Get("Retry-After") == "" {
		t.Fatalf("want 429 with Retry-After, got %d", r.StatusCode)
	}
	if r, _ := h.chat(t, "sk-globex", "llama-3-8b", false); r.StatusCode != 200 {
		t.Fatal("one tenant's rate limit must not affect another")
	}

	hb := newHarness(t, 0.006, 0) // two calls cost 0.008 > budget
	hb.chat(t, "sk-acme", "llama-3-8b", false)
	hb.chat(t, "sk-acme", "llama-3-8b", false)
	if r, _ := hb.chat(t, "sk-acme", "llama-3-8b", false); r.StatusCode != 402 {
		t.Fatalf("want 402 once budget is spent, got %d", r.StatusCode)
	}
}

func TestFailoverToBackup(t *testing.T) {
	h := newHarness(t, 0, 0)
	h.pStatus.Store(503)
	r, _ := h.chat(t, "sk-acme", "llama-3-8b", false)
	if r.StatusCode != 200 || r.Header.Get("X-Tenantgate-Upstream") != "backup" {
		t.Fatalf("status=%d upstream=%s", r.StatusCode, r.Header.Get("X-Tenantgate-Upstream"))
	}
	for i := 0; i < router.Threshold; i++ {
		h.chat(t, "sk-acme", "llama-3-8b", false)
	}
	before := h.pHits.Load()
	h.chat(t, "sk-acme", "llama-3-8b", false)
	if h.pHits.Load() != before {
		t.Fatal("open breaker should stop sending traffic to primary")
	}
	h.bSt.Store(503)
	if r, _ := h.chat(t, "sk-globex", "gpt-4o", false); r.StatusCode != 502 {
		t.Fatalf("no healthy upstream for gpt-4o: want 502, got %d", r.StatusCode)
	}
}

func TestStreamingUsage(t *testing.T) {
	h := newHarness(t, 0, 0)
	r, body := h.chat(t, "sk-acme", "llama-3-8b", true)
	if r.StatusCode != 200 || !strings.Contains(body, "[DONE]") {
		t.Fatalf("stream relay broken: %d %q", r.StatusCode, body)
	}
	// 100 * 0.002/1k + 50 * 0.004/1k = 0.0004
	if got := spent(h.gw, "acme"); got != 0.0004 {
		t.Fatalf("streamed spend = %v, want 0.0004", got)
	}
}

func TestAirGapBlocksPublicUpstream(t *testing.T) {
	h := newHarness(t, 0, 0)
	h.gw.Router = router.New([]config.Upstream{{Name: "public", BaseURL: "http://1.1.1.1", Models: []string{"llama-3-8b"}}})
	h.gw.Client = &http.Client{Transport: &http.Transport{DialContext: egress.Guard{AirGapped: true}.DialContext}}
	if r, _ := h.chat(t, "sk-acme", "llama-3-8b", false); r.StatusCode != 502 {
		t.Fatalf("air-gapped gateway must refuse public upstream, got %d", r.StatusCode)
	}
}

func spent(g *Gateway, tenant string) float64 {
	v, _ := g.Ledger.Spent(context.Background(), tenant)
	return v
}

type brokenLedger struct{ limits.MemoryLedger }

func (brokenLedger) Exceeded(context.Context, string, float64) (bool, error) {
	return false, errors.New("connection refused")
}

func TestLedgerOutageFailsClosedForCappedTenants(t *testing.T) {
	h := newHarness(t, 5, 0) // acme is budget-capped, globex is not
	h.gw.Ledger = &brokenLedger{*limits.NewMemoryLedger()}
	if r, _ := h.chat(t, "sk-acme", "llama-3-8b", false); r.StatusCode != 503 {
		t.Fatalf("capped tenant must fail closed when the ledger is down, got %d", r.StatusCode)
	}
	h.gw.LedgerFailOpen = true
	if r, _ := h.chat(t, "sk-acme", "llama-3-8b", false); r.StatusCode != 200 {
		t.Fatalf("fail-open must let the request through, got %d", r.StatusCode)
	}
}
