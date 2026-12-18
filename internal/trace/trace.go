// Package trace implements W3C Trace Context propagation and a minimal
// OpenTelemetry exporter that ships spans as OTLP/HTTP JSON to any OTel
// Collector (POST {endpoint}/v1/traces). No OTel SDK dependency is required.
package trace

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Span struct {
	TraceID, SpanID, ParentID string
	Name                      string
	Start, End                time.Time
	Attrs                     map[string]any
	Error                     string
	exp                       *Exporter
}

type ctxKey struct{}

func newID(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ParseTraceparent extracts trace and parent span ids from a W3C header.
func ParseTraceparent(h string) (traceID, parentID string, ok bool) {
	p := strings.Split(strings.TrimSpace(h), "-")
	if len(p) != 4 || len(p[1]) != 32 || len(p[2]) != 16 || p[1] == strings.Repeat("0", 32) {
		return "", "", false
	}
	if _, err := hex.DecodeString(p[1] + p[2]); err != nil {
		return "", "", false
	}
	return p[1], p[2], true
}

// Traceparent formats the header to propagate this span downstream.
func (s *Span) Traceparent() string { return "00-" + s.TraceID + "-" + s.SpanID + "-01" }

// Start begins a span, continuing the trace in ctx or the incoming header.
func (e *Exporter) Start(ctx context.Context, name, incoming string) (context.Context, *Span) {
	s := &Span{Name: name, SpanID: newID(8), Start: time.Now(), Attrs: map[string]any{}, exp: e}
	if parent, ok := ctx.Value(ctxKey{}).(*Span); ok {
		s.TraceID, s.ParentID = parent.TraceID, parent.SpanID
	} else if tid, pid, ok := ParseTraceparent(incoming); ok {
		s.TraceID, s.ParentID = tid, pid
	} else {
		s.TraceID = newID(16)
	}
	return context.WithValue(ctx, ctxKey{}, s), s
}

func (s *Span) Set(k string, v any) { s.Attrs[k] = v }
func (s *Span) Fail(err error) {
	if err != nil {
		s.Error = err.Error()
	}
}

func (s *Span) Finish() {
	s.End = time.Now()
	if s.exp != nil {
		s.exp.enqueue(s)
	}
}

// Exporter batches finished spans and flushes them periodically.
// A nil endpoint makes it a no-op, so tracing is opt-in.
type Exporter struct {
	endpoint string
	service  string
	client   *http.Client
	mu       sync.Mutex
	buf      []*Span
	stop     chan struct{}
	done     chan struct{}
}

func NewExporter(endpoint, service string, client *http.Client) *Exporter {
	e := &Exporter{endpoint: strings.TrimRight(endpoint, "/"), service: service, client: client,
		stop: make(chan struct{}), done: make(chan struct{})}
	go e.loop()
	return e
}

func (e *Exporter) enqueue(s *Span) {
	if e.endpoint == "" {
		return
	}
	e.mu.Lock()
	if len(e.buf) < 10000 { // bounded: drop rather than exhaust memory if the collector is down
		e.buf = append(e.buf, s)
	}
	e.mu.Unlock()
}

func (e *Exporter) loop() {
	defer close(e.done)
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			e.Flush()
		case <-e.stop:
			e.Flush()
			return
		}
	}
}

func (e *Exporter) Shutdown() { close(e.stop); <-e.done }

type kv struct {
	Key   string         `json:"key"`
	Value map[string]any `json:"value"`
}

func attr(k string, v any) kv {
	switch x := v.(type) {
	case int:
		return kv{k, map[string]any{"intValue": strconv.Itoa(x)}}
	case int64:
		return kv{k, map[string]any{"intValue": strconv.FormatInt(x, 10)}}
	case float64:
		return kv{k, map[string]any{"doubleValue": x}}
	case bool:
		return kv{k, map[string]any{"boolValue": x}}
	default:
		return kv{k, map[string]any{"stringValue": toString(x)}}
	}
}

func toString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// Flush sends buffered spans as one OTLP ExportTraceServiceRequest.
func (e *Exporter) Flush() {
	e.mu.Lock()
	spans := e.buf
	e.buf = nil
	e.mu.Unlock()
	if len(spans) == 0 || e.endpoint == "" {
		return
	}
	out := make([]map[string]any, 0, len(spans))
	for _, s := range spans {
		attrs := make([]kv, 0, len(s.Attrs))
		for k, v := range s.Attrs {
			attrs = append(attrs, attr(k, v))
		}
		status := map[string]any{"code": 1}
		if s.Error != "" {
			status = map[string]any{"code": 2, "message": s.Error}
		}
		out = append(out, map[string]any{
			"traceId": s.TraceID, "spanId": s.SpanID, "parentSpanId": s.ParentID,
			"name": s.Name, "kind": 2,
			"startTimeUnixNano": strconv.FormatInt(s.Start.UnixNano(), 10),
			"endTimeUnixNano":   strconv.FormatInt(s.End.UnixNano(), 10),
			"attributes":        attrs, "status": status,
		})
	}
	body, _ := json.Marshal(map[string]any{"resourceSpans": []any{map[string]any{
		"resource":   map[string]any{"attributes": []kv{attr("service.name", e.service)}},
		"scopeSpans": []any{map[string]any{"scope": map[string]any{"name": "tenantgate"}, "spans": out}},
	}}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint+"/v1/traces", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		slog.Warn("otlp export failed", "err", err, "spans", len(spans))
		return
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		slog.Warn("otlp export rejected", "status", resp.StatusCode, "spans", len(spans))
	}
}
