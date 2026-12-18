package trace

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTraceparentAndExport(t *testing.T) {
	if _, _, ok := ParseTraceparent("garbage"); ok {
		t.Fatal("garbage accepted")
	}
	in := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	var got map[string]any
	col := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/traces" {
			t.Errorf("path = %s", r.URL.Path)
		}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &got)
	}))
	defer col.Close()

	e := NewExporter(col.URL, "test", col.Client())
	ctx, parent := e.Start(context.Background(), "parent", in)
	if parent.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" || parent.ParentID != "00f067aa0ba902b7" {
		t.Fatalf("did not continue incoming trace: %+v", parent)
	}
	_, child := e.Start(ctx, "child", "")
	if child.TraceID != parent.TraceID || child.ParentID != parent.SpanID {
		t.Fatal("child not linked to parent")
	}
	child.Set("tokens", 42)
	child.Finish()
	parent.Finish()
	e.Shutdown()

	rs := got["resourceSpans"].([]any)[0].(map[string]any)
	spans := rs["scopeSpans"].([]any)[0].(map[string]any)["spans"].([]any)
	if len(spans) != 2 {
		t.Fatalf("exported %d spans, want 2", len(spans))
	}
}
