// Package metrics is a small, dependency-free Prometheus exposition library.
//
// It supports labelled counters, gauges and histograms and renders the
// Prometheus text format (v0.0.4), which is all a scrape needs. Keeping it
// in-tree means the gateway binary has zero third-party dependencies, which
// simplifies supply-chain review for air-gapped and regulated customers.
package metrics

import (
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
)

type kind string

const (
	counter   kind = "counter"
	gauge     kind = "gauge"
	histogram kind = "histogram"
)

type Registry struct {
	mu       sync.Mutex
	families []*family
}

func NewRegistry() *Registry { return &Registry{} }

type family struct {
	name, help string
	kind       kind
	labels     []string
	buckets    []float64
	mu         sync.Mutex
	series     map[string]*series
}

type series struct {
	labelVals []string
	value     float64
	counts    []uint64 // histogram bucket counts (non-cumulative)
	sum       float64
	count     uint64
}

func (r *Registry) add(f *family) *family {
	f.series = map[string]*series{}
	r.mu.Lock()
	r.families = append(r.families, f)
	r.mu.Unlock()
	return f
}

type Vec struct{ f *family }

func (r *Registry) Counter(name, help string, labels ...string) Vec {
	return Vec{r.add(&family{name: name, help: help, kind: counter, labels: labels})}
}

func (r *Registry) Gauge(name, help string, labels ...string) Vec {
	return Vec{r.add(&family{name: name, help: help, kind: gauge, labels: labels})}
}

func (r *Registry) Histogram(name, help string, buckets []float64, labels ...string) Vec {
	b := append([]float64(nil), buckets...)
	sort.Float64s(b)
	return Vec{r.add(&family{name: name, help: help, kind: histogram, labels: labels, buckets: b})}
}

func (v Vec) get(vals []string) *series {
	if len(vals) != len(v.f.labels) {
		panic(fmt.Sprintf("metric %s: want %d labels, got %d", v.f.name, len(v.f.labels), len(vals)))
	}
	key := strings.Join(vals, "\xff")
	s, ok := v.f.series[key]
	if !ok {
		s = &series{labelVals: append([]string(nil), vals...)}
		if v.f.kind == histogram {
			s.counts = make([]uint64, len(v.f.buckets))
		}
		v.f.series[key] = s
	}
	return s
}

// Add increments a counter or gauge.
func (v Vec) Add(delta float64, labelVals ...string) {
	if v.f.kind == counter && delta < 0 {
		panic("counter cannot decrease")
	}
	v.f.mu.Lock()
	v.get(labelVals).value += delta
	v.f.mu.Unlock()
}

func (v Vec) Inc(labelVals ...string) { v.Add(1, labelVals...) }

// Set sets a gauge.
func (v Vec) Set(val float64, labelVals ...string) {
	v.f.mu.Lock()
	v.get(labelVals).value = val
	v.f.mu.Unlock()
}

// Observe records a histogram sample.
func (v Vec) Observe(val float64, labelVals ...string) {
	v.f.mu.Lock()
	s := v.get(labelVals)
	for i, ub := range v.f.buckets {
		if val <= ub {
			s.counts[i]++
			break
		}
	}
	s.sum += val
	s.count++
	v.f.mu.Unlock()
}

func esc(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`).Replace(s)
}

func labelStr(names, vals []string, extra ...string) string {
	parts := make([]string, 0, len(names)+1)
	for i, n := range names {
		parts = append(parts, fmt.Sprintf(`%s="%s"`, n, esc(vals[i])))
	}
	if len(extra) == 2 {
		parts = append(parts, fmt.Sprintf(`%s="%s"`, extra[0], extra[1]))
	}
	if len(parts) == 0 {
		return ""
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func num(f float64) string {
	if math.IsInf(f, 1) {
		return "+Inf"
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

// WriteTo renders all metrics in Prometheus text format.
func (r *Registry) WriteTo(w io.Writer) (int64, error) {
	var sb strings.Builder
	r.mu.Lock()
	fams := append([]*family(nil), r.families...)
	r.mu.Unlock()
	for _, f := range fams {
		fmt.Fprintf(&sb, "# HELP %s %s\n# TYPE %s %s\n", f.name, f.help, f.name, f.kind)
		f.mu.Lock()
		keys := make([]string, 0, len(f.series))
		for k := range f.series {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			s := f.series[k]
			if f.kind != histogram {
				fmt.Fprintf(&sb, "%s%s %s\n", f.name, labelStr(f.labels, s.labelVals), num(s.value))
				continue
			}
			var cum uint64
			for i, ub := range f.buckets {
				cum += s.counts[i]
				fmt.Fprintf(&sb, "%s_bucket%s %d\n", f.name, labelStr(f.labels, s.labelVals, "le", num(ub)), cum)
			}
			fmt.Fprintf(&sb, "%s_bucket%s %d\n", f.name, labelStr(f.labels, s.labelVals, "le", "+Inf"), s.count)
			fmt.Fprintf(&sb, "%s_sum%s %s\n", f.name, labelStr(f.labels, s.labelVals), num(s.sum))
			fmt.Fprintf(&sb, "%s_count%s %d\n", f.name, labelStr(f.labels, s.labelVals), s.count)
		}
		f.mu.Unlock()
	}
	n, err := io.WriteString(w, sb.String())
	return int64(n), err
}
