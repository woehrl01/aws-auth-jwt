package main

import (
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func measureTime(promHistogram prometheus.Histogram) func() {
	start := time.Now()
	return func() {
		promHistogram.Observe(time.Since(start).Seconds())
	}
}

// maxAudienceLabels caps the number of distinct audience label values, because the
// audience is chosen by the caller and would otherwise grow the metric without bound.
const maxAudienceLabels = 50

// otherLabel replaces label values once the cap is reached.
const otherLabel = "_other"

var audienceLabels = newBoundedLabels(maxAudienceLabels)

// boundedLabels passes through the first max distinct values and maps every further
// value to otherLabel.
type boundedLabels struct {
	mu     sync.Mutex
	max    int
	values map[string]struct{}
}

func newBoundedLabels(max int) *boundedLabels {
	return &boundedLabels{max: max, values: map[string]struct{}{}}
}

func (b *boundedLabels) value(v string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.values[v]; ok {
		return v
	}
	if len(b.values) >= b.max {
		return otherLabel
	}
	b.values[v] = struct{}{}
	return v
}
