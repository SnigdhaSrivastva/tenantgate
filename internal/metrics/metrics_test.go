package metrics

import (
	"strings"
	"testing"
)

func TestExposition(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("req_total", "Requests.", "tenant")
	h := r.Histogram("lat_seconds", "Latency.", []float64{0.1, 1}, "model")
	c.Inc(`ac"me`)
	c.Add(2, `ac"me`)
	h.Observe(0.05, "m")
	h.Observe(0.5, "m")
	h.Observe(5, "m")
	var sb strings.Builder
	r.WriteTo(&sb)
	out := sb.String()
	for _, want := range []string{
		"# TYPE req_total counter",
		`req_total{tenant="ac\"me"} 3`,
		`lat_seconds_bucket{model="m",le="0.1"} 1`,
		`lat_seconds_bucket{model="m",le="1"} 2`,
		`lat_seconds_bucket{model="m",le="+Inf"} 3`,
		`lat_seconds_sum{model="m"} 5.55`,
		`lat_seconds_count{model="m"} 3`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}
