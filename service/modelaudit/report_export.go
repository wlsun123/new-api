package modelaudit

import (
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/model"
)

// BuildComplianceReportHTML generates a printable HTML compliance report covering
// audit metrics, active exemptions, alerts, and secondary access logs.
func BuildComplianceReportHTML(hours int) (string, error) {
	if hours <= 0 {
		hours = 24 * 7
	}
	now := time.Now()
	since := now.Add(-time.Duration(hours) * time.Hour).Unix()

	overview, err := model.GetModelAuditOverview(since)
	if err != nil {
		return "", err
	}
	policies, _ := model.ListModelAuditPolicies()
	alerts, _, _ := model.ListModelAuditAlerts("", 1, 50)
	events, _, _ := model.ListModelAuditEvents(model.ModelAuditEventFilter{StartTime: since}, 1, 50)
	adminLogs, _ := model.ListRecentModelAuditAdminLogs(30)

	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>Model Audit Compliance Report</title>`)
	b.WriteString(`<style>body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;margin:32px;color:#0f172a;line-height:1.5}h1,h2{margin:0 0 12px}table{width:100%;border-collapse:collapse;margin:12px 0 24px;font-size:13px}th,td{border-bottom:1px solid #cbd5e1;padding:8px 10px;text-align:left;vertical-align:top}th{background:#f8fafc;font-weight:600}.kpis{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:16px 0 28px}.kpi{border:1px solid #cbd5e1;padding:12px}.kpi .val{font-size:24px;font-weight:700}.meta{color:#475569;font-size:13px;margin-bottom:20px}</style></head><body>`)
	fmt.Fprintf(&b, `<h1>Model Audit Compliance Report</h1><div class="meta">Generated: %s | Window: Last %d hours</div>`,
		html.EscapeString(now.Format(time.RFC3339)), hours)

	b.WriteString(`<div class="kpis">`)
	fmt.Fprintf(&b, `<div class="kpi"><div>Total Events</div><div class="val">%d</div></div>`, overview.TotalEvents)
	fmt.Fprintf(&b, `<div class="kpi"><div>Blocked / Truncated</div><div class="val">%d</div></div>`, overview.BlockedCount)
	fmt.Fprintf(&b, `<div class="kpi"><div>PII / Content Redacted</div><div class="val">%d</div></div>`, overview.RedactedCount)
	fmt.Fprintf(&b, `<div class="kpi"><div>Open Alerts</div><div class="val">%d</div></div>`, overview.OpenAlerts)
	fmt.Fprintf(&b, `<div class="kpi"><div>Avg Latency (ms)</div><div class="val">%.1f</div></div>`, overview.AvgLatencyMs)
	b.WriteString(`</div>`)

	b.WriteString(`<h2>1. Active Policies &amp; Temporary Exemptions</h2><table><thead><tr><th>ID</th><th>Name</th><th>Tier / Target</th><th>Flags</th><th>Capture / Retention</th><th>Expires At</th></tr></thead><tbody>`)
	for _, p := range policies {
		exp := "Permanent"
		if p.ExpiresAt > 0 {
			exp = time.Unix(p.ExpiresAt, 0).Format(time.RFC3339)
		}
		fmt.Fprintf(&b, `<tr><td>%d</td><td>%s</td><td>%s:%s</td><td>enabled=%v bypass=%v audit_only=%v</td><td>%s / %s</td><td>%s</td></tr>`,
			p.Id,
			html.EscapeString(p.Name),
			html.EscapeString(p.TargetType),
			html.EscapeString(p.TargetId),
			p.Enabled, p.BypassAll, p.AuditOnly,
			html.EscapeString(p.CaptureMode),
			html.EscapeString(p.PayloadRetentionMode),
			html.EscapeString(exp),
		)
	}
	b.WriteString(`</tbody></table>`)

	b.WriteString(`<h2>2. Alerts Summary</h2><table><thead><tr><th>ID</th><th>Type</th><th>Severity</th><th>Status</th><th>User / Token</th><th>Summary</th></tr></thead><tbody>`)
	for _, a := range alerts {
		fmt.Fprintf(&b, `<tr><td>%d</td><td>%s</td><td>%s</td><td>%s</td><td>u=%d t=%d</td><td>%s</td></tr>`,
			a.Id,
			html.EscapeString(a.AlertType),
			html.EscapeString(a.Severity),
			html.EscapeString(a.Status),
			a.TargetUserId, a.TargetTokenId,
			html.EscapeString(a.Summary),
		)
	}
	b.WriteString(`</tbody></table>`)

	b.WriteString(`<h2>3. Recent Audited Events (Masked Metadata)</h2><table><thead><tr><th>Time</th><th>Event ID</th><th>User</th><th>Model</th><th>Sync / Async</th><th>Risk</th><th>Categories</th></tr></thead><tbody>`)
	for _, ev := range events {
		fmt.Fprintf(&b, `<tr><td>%s</td><td>%s</td><td>%s (#%d)</td><td>%s</td><td>%s / %s</td><td>%s</td><td>%s</td></tr>`,
			html.EscapeString(time.Unix(ev.CreatedAt, 0).Format(time.RFC3339)),
			html.EscapeString(ev.EventId),
			html.EscapeString(ev.Username), ev.UserId,
			html.EscapeString(ev.ModelName),
			html.EscapeString(ev.SyncDecision), html.EscapeString(ev.AsyncDecision),
			html.EscapeString(ev.RiskLevel),
			html.EscapeString(ev.HitCategories),
		)
	}
	b.WriteString(`</tbody></table>`)

	b.WriteString(`<h2>4. Secondary Admin Access &amp; Configuration Trail</h2><table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Detail</th></tr></thead><tbody>`)
	for _, l := range adminLogs {
		fmt.Fprintf(&b, `<tr><td>%s</td><td>%s (#%d)</td><td>%s</td><td>%s</td></tr>`,
			html.EscapeString(time.Unix(l.CreatedAt, 0).Format(time.RFC3339)),
			html.EscapeString(l.Username), l.UserId,
			html.EscapeString(l.Action),
			html.EscapeString(l.Content),
		)
	}
	b.WriteString(`</tbody></table></body></html>`)
	return b.String(), nil
}
