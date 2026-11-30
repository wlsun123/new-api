package modelaudit

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const syncLatencyRingSize = 256

type AuditMetricsSnapshot struct {
	SyncChecks       int64   `json:"sync_checks"`
	SyncBlocks       int64   `json:"sync_blocks"`
	SyncRedacts      int64   `json:"sync_redacts"`
	SyncP95Ms        float64 `json:"sync_p95_ms"`
	RemoteCalls      int64   `json:"remote_calls"`
	RemoteErrors     int64   `json:"remote_errors"`
	RemoteDegraded   bool    `json:"remote_degraded"`
	RemoteLastError  string  `json:"remote_last_error,omitempty"`
	RemoteLastFailAt int64   `json:"remote_last_fail_at,omitempty"`
}

type auditMetricsTracker struct {
	syncChecks   atomic.Int64
	syncBlocks   atomic.Int64
	syncRedacts  atomic.Int64
	remoteCalls  atomic.Int64
	remoteErrors atomic.Int64

	mu             sync.Mutex
	latenciesMs    [syncLatencyRingSize]float64
	latCount       int
	latPos         int
	remoteDegraded bool
	remoteLastErr  string
	remoteLastFail int64
}

var defaultMetrics = &auditMetricsTracker{}

func DefaultMetrics() *auditMetricsTracker {
	return defaultMetrics
}

func (m *auditMetricsTracker) RecordSync(duration time.Duration, decision string) {
	m.syncChecks.Add(1)
	switch decision {
	case "block", "truncate":
		m.syncBlocks.Add(1)
	case "redact":
		m.syncRedacts.Add(1)
	}
	ms := float64(duration.Microseconds()) / 1000.0
	m.mu.Lock()
	m.latenciesMs[m.latPos] = ms
	m.latPos = (m.latPos + 1) % syncLatencyRingSize
	if m.latCount < syncLatencyRingSize {
		m.latCount++
	}
	m.mu.Unlock()
}

func (m *auditMetricsTracker) RecordRemoteResult(err error) {
	m.remoteCalls.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.remoteErrors.Add(1)
		m.remoteDegraded = true
		m.remoteLastErr = err.Error()
		m.remoteLastFail = time.Now().Unix()
	} else {
		m.remoteDegraded = false
	}
}

func (m *auditMetricsTracker) Snapshot() AuditMetricsSnapshot {
	m.mu.Lock()
	n := m.latCount
	samples := make([]float64, n)
	copy(samples, m.latenciesMs[:n])
	degraded := m.remoteDegraded
	lastErr := m.remoteLastErr
	lastFail := m.remoteLastFail
	m.mu.Unlock()

	p95 := 0.0
	if n > 0 {
		slices.Sort(samples)
		idx := max(0, int(float64(n-1)*0.95))
		p95 = samples[idx]
	}
	return AuditMetricsSnapshot{
		SyncChecks:       m.syncChecks.Load(),
		SyncBlocks:       m.syncBlocks.Load(),
		SyncRedacts:      m.syncRedacts.Load(),
		SyncP95Ms:        p95,
		RemoteCalls:      m.remoteCalls.Load(),
		RemoteErrors:     m.remoteErrors.Load(),
		RemoteDegraded:   degraded,
		RemoteLastError:  lastErr,
		RemoteLastFailAt: lastFail,
	}
}

// RenderPrometheusText exports model_audit operational gauges and counters in Prometheus exposition format.
func RenderPrometheusText() string {
	ms := DefaultMetrics().Snapshot()
	qs := DefaultAsyncQueue().Stats()
	hs := BuildSystemHealth()

	var b strings.Builder
	b.WriteString("# HELP model_audit_sync_checks_total Total synchronous ingress checks executed.\n")
	b.WriteString("# TYPE model_audit_sync_checks_total counter\n")
	fmt.Fprintf(&b, "model_audit_sync_checks_total %d\n", ms.SyncChecks)

	b.WriteString("# HELP model_audit_sync_blocks_total Total requests blocked or truncated.\n")
	b.WriteString("# TYPE model_audit_sync_blocks_total counter\n")
	fmt.Fprintf(&b, "model_audit_sync_blocks_total %d\n", ms.SyncBlocks)

	b.WriteString("# HELP model_audit_sync_redacts_total Total requests with PII or text redactions.\n")
	b.WriteString("# TYPE model_audit_sync_redacts_total counter\n")
	fmt.Fprintf(&b, "model_audit_sync_redacts_total %d\n", ms.SyncRedacts)

	b.WriteString("# HELP model_audit_sync_p95_ms P95 synchronous ingress inspection latency in milliseconds.\n")
	b.WriteString("# TYPE model_audit_sync_p95_ms gauge\n")
	fmt.Fprintf(&b, "model_audit_sync_p95_ms %.3f\n", ms.SyncP95Ms)

	b.WriteString("# HELP model_audit_async_queue_pending Current buffered items in async queue.\n")
	b.WriteString("# TYPE model_audit_async_queue_pending gauge\n")
	fmt.Fprintf(&b, "model_audit_async_queue_pending %d\n", qs.Pending)

	b.WriteString("# HELP model_audit_async_queue_dropped_total Dropped async audit tasks due to backpressure.\n")
	b.WriteString("# TYPE model_audit_async_queue_dropped_total counter\n")
	fmt.Fprintf(&b, "model_audit_async_queue_dropped_total %d\n", qs.Dropped)

	b.WriteString("# HELP model_audit_remote_degraded Whether the remote moderation/sidecar detector recently failed (1=yes, 0=no).\n")
	b.WriteString("# TYPE model_audit_remote_degraded gauge\n")
	degradedVal := 0
	if ms.RemoteDegraded {
		degradedVal = 1
	}
	fmt.Fprintf(&b, "model_audit_remote_degraded %d\n", degradedVal)

	b.WriteString("# HELP model_audit_artifact_disk_usage_ratio Ratio of local artifact disk usage against configured watermark.\n")
	b.WriteString("# TYPE model_audit_artifact_disk_usage_ratio gauge\n")
	fmt.Fprintf(&b, "model_audit_artifact_disk_usage_ratio %.4f\n", hs.DiskUsageRatio)
	return b.String()
}
