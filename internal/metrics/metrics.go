// Package metrics is a small registry of counters, gauges and histograms
// exposed in the Prometheus text format (version 0.0.4), and the handler
// that serves them with health checks (ADR 0016).
//
// Label values come only from the configuration (route, application, scope
// and realm names) and from fixed vocabularies, so the number of series is
// bounded. Nothing identifying a user, session or client is ever a label.
package metrics

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// Registry holds metric families in registration order.
type Registry struct {
	mu       sync.Mutex
	families []family
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{} }

type family interface {
	write(w *bufio.Writer)
}

func (r *Registry) add(f family) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.families = append(r.families, f)
}

// WriteTo writes every family in the text exposition format.
func (r *Registry) WriteTo(w io.Writer) (int64, error) {
	r.mu.Lock()
	fams := slices.Clone(r.families)
	r.mu.Unlock()
	cw := &countingWriter{w: w}
	bw := bufio.NewWriter(cw)
	for _, f := range fams {
		f.write(bw)
	}
	err := bw.Flush()
	return cw.n, err
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func header(w *bufio.Writer, name, help, typ string) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, escapeHelp(help), name, typ)
}

func escapeHelp(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`).Replace(s)
}

func escapeLabel(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`).Replace(s)
}

// labelString renders {a="x",b="y"}; extra is appended (for "le").
func labelString(names, values []string, extra ...string) string {
	if len(names) == 0 && len(extra) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, n := range names {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(n + `="` + escapeLabel(values[i]) + `"`)
	}
	for i := 0; i+1 < len(extra); i += 2 {
		if b.Len() > 1 {
			b.WriteByte(',')
		}
		b.WriteString(extra[i] + `="` + escapeLabel(extra[i+1]) + `"`)
	}
	b.WriteByte('}')
	return b.String()
}

func formatFloat(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

const sep = "\xff"

// vec maps label value tuples to series.
type vec[T any] struct {
	name, help string
	labels     []string
	mu         sync.RWMutex
	series     map[string]*T
	newT       func() *T
}

func (v *vec[T]) get(values []string) *T {
	if len(values) != len(v.labels) {
		panic(fmt.Sprintf("metrics: %s takes %d label values, got %d", v.name, len(v.labels), len(values)))
	}
	key := strings.Join(values, sep)
	v.mu.RLock()
	s, ok := v.series[key]
	v.mu.RUnlock()
	if ok {
		return s
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if s, ok = v.series[key]; !ok {
		s = v.newT()
		v.series[key] = s
	}
	return s
}

// sorted returns the series in a stable order.
func (v *vec[T]) sorted() (keys []string, series []*T) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	keys = make([]string, 0, len(v.series))
	for k := range v.series {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		series = append(series, v.series[k])
	}
	return keys, series
}

func (v *vec[T]) values(key string) []string {
	if len(v.labels) == 0 {
		return nil
	}
	return strings.Split(key, sep)
}

// Counter is a monotonically increasing count, partitioned by labels.
type Counter struct{ v vec[atomic.Uint64] }

// NewCounter registers a counter.
func (r *Registry) NewCounter(name, help string, labels ...string) *Counter {
	c := &Counter{vec[atomic.Uint64]{name: name, help: help, labels: labels,
		series: map[string]*atomic.Uint64{}, newT: func() *atomic.Uint64 { return new(atomic.Uint64) }}}
	r.add(c)
	return c
}

// Inc adds one to the series with the given label values.
func (c *Counter) Inc(values ...string) { c.Add(1, values...) }

// Add adds n to the series with the given label values.
func (c *Counter) Add(n uint64, values ...string) {
	if c == nil {
		return
	}
	c.v.get(values).Add(n)
}

// Value returns the current value of a series (for tests).
func (c *Counter) Value(values ...string) uint64 { return c.v.get(values).Load() }

func (c *Counter) write(w *bufio.Writer) {
	header(w, c.v.name, c.v.help, "counter")
	keys, series := c.v.sorted()
	for i, k := range keys {
		fmt.Fprintf(w, "%s%s %d\n", c.v.name, labelString(c.v.labels, c.v.values(k)), series[i].Load())
	}
}

// Gauge is a value that goes up and down, partitioned by labels.
type Gauge struct{ v vec[atomic.Int64] }

// NewGauge registers a gauge.
func (r *Registry) NewGauge(name, help string, labels ...string) *Gauge {
	g := &Gauge{vec[atomic.Int64]{name: name, help: help, labels: labels,
		series: map[string]*atomic.Int64{}, newT: func() *atomic.Int64 { return new(atomic.Int64) }}}
	r.add(g)
	return g
}

// Add adds n (which may be negative) to a series.
func (g *Gauge) Add(n int64, values ...string) {
	if g == nil {
		return
	}
	g.v.get(values).Add(n)
}

// Set sets a series.
func (g *Gauge) Set(n int64, values ...string) {
	if g == nil {
		return
	}
	g.v.get(values).Store(n)
}

func (g *Gauge) write(w *bufio.Writer) {
	header(w, g.v.name, g.v.help, "gauge")
	keys, series := g.v.sorted()
	for i, k := range keys {
		fmt.Fprintf(w, "%s%s %d\n", g.v.name, labelString(g.v.labels, g.v.values(k)), series[i].Load())
	}
}

// Histogram counts observations into cumulative buckets.
type Histogram struct {
	v       vec[histSeries]
	buckets []float64
}

type histSeries struct {
	mu     sync.Mutex
	counts []uint64 // per bucket, not cumulative; last is +Inf
	sum    float64
	n      uint64
}

// DurationBuckets suit request latencies in seconds.
var DurationBuckets = []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}

// NewHistogram registers a histogram with the given upper bounds.
func (r *Registry) NewHistogram(name, help string, buckets []float64, labels ...string) *Histogram {
	h := &Histogram{buckets: buckets}
	h.v = vec[histSeries]{name: name, help: help, labels: labels, series: map[string]*histSeries{},
		newT: func() *histSeries { return &histSeries{counts: make([]uint64, len(buckets)+1)} }}
	r.add(h)
	return h
}

// Observe records one observation.
func (h *Histogram) Observe(v float64, values ...string) {
	if h == nil {
		return
	}
	s := h.v.get(values)
	i := sort.SearchFloat64s(h.buckets, v) // first bucket with bound >= v
	s.mu.Lock()
	s.counts[i]++
	s.sum += v
	s.n++
	s.mu.Unlock()
}

func (h *Histogram) write(w *bufio.Writer) {
	name := h.v.name
	header(w, name, h.v.help, "histogram")
	keys, series := h.v.sorted()
	for i, k := range keys {
		vals := h.v.values(k)
		s := series[i]
		s.mu.Lock()
		counts, sum, n := slices.Clone(s.counts), s.sum, s.n
		s.mu.Unlock()
		var cum uint64
		for j, b := range h.buckets {
			cum += counts[j]
			fmt.Fprintf(w, "%s_bucket%s %d\n", name, labelString(h.v.labels, vals, "le", formatFloat(b)), cum)
		}
		fmt.Fprintf(w, "%s_bucket%s %d\n", name, labelString(h.v.labels, vals, "le", "+Inf"), n)
		fmt.Fprintf(w, "%s_sum%s %s\n", name, labelString(h.v.labels, vals), formatFloat(sum))
		fmt.Fprintf(w, "%s_count%s %d\n", name, labelString(h.v.labels, vals), n)
	}
}

// Sample is one value reported by a collector.
type Sample struct {
	Labels []string
	Value  float64
}

// Collected is a gauge whose samples are computed at each scrape.
type Collected struct {
	name, help string
	labels     []string
	collect    func() []Sample
}

// NewCollected registers a gauge computed by collect at scrape time. A
// collector that fails returns no samples; the failure shows in readiness.
func (r *Registry) NewCollected(name, help string, labels []string, collect func() []Sample) {
	r.add(&Collected{name: name, help: help, labels: labels, collect: collect})
}

func (c *Collected) write(w *bufio.Writer) {
	samples := c.collect()
	header(w, c.name, c.help, "gauge")
	sort.SliceStable(samples, func(i, j int) bool {
		return strings.Join(samples[i].Labels, sep) < strings.Join(samples[j].Labels, sep)
	})
	for _, s := range samples {
		fmt.Fprintf(w, "%s%s %s\n", c.name, labelString(c.labels, s.Labels), formatFloat(s.Value))
	}
}
