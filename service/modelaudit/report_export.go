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

// BuildComplianceReportPDF generates a valid printable PDF 1.4 binary compliance report.
// The built-in Helvetica Type1 font covers ASCII only, so non-ASCII values are
// replaced with '?' and long values are truncated. Use the HTML export when the
// report must preserve Unicode. A PDF is a point-in-time snapshot, not WORM
// storage; retain it in immutable storage if the compliance regime requires it.
func BuildComplianceReportPDF(hours int) ([]byte, error) {
	if hours <= 0 {
		hours = 24 * 7
	}
	now := time.Now()
	since := now.Add(-time.Duration(hours) * time.Hour).Unix()

	overview, err := model.GetModelAuditOverview(since)
	if err != nil {
		return nil, err
	}
	policies, _ := model.ListModelAuditPolicies()
	alerts, _, _ := model.ListModelAuditAlerts("", 1, 20)
	events, _, _ := model.ListModelAuditEvents(model.ModelAuditEventFilter{StartTime: since}, 1, 20)
	adminLogs, _ := model.ListRecentModelAuditAdminLogs(15)

	var lines []string
	lines = append(lines,
		"Model Audit Compliance Report",
		fmt.Sprintf("Generated: %s | Window: Last %d hours", now.Format(time.RFC3339), hours),
		fmt.Sprintf("KPIs: Total=%d Blocked=%d Redacted=%d OpenAlerts=%d AvgLatency=%.1fms",
			overview.TotalEvents, overview.BlockedCount, overview.RedactedCount, overview.OpenAlerts, overview.AvgLatencyMs),
		"--- 1. Active Policies & Temporary Exemptions ---",
	)
	for _, p := range policies {
		exp := "Permanent"
		if p.ExpiresAt > 0 {
			exp = time.Unix(p.ExpiresAt, 0).Format("2006-01-02 15:04")
		}
		lines = append(lines, fmt.Sprintf("#%d %s (%s:%s) enabled=%v bypass=%v audit_only=%v exp=%s",
			p.Id, asciiSafePDF(p.Name), p.TargetType, asciiSafePDF(p.TargetId), p.Enabled, p.BypassAll, p.AuditOnly, exp))
	}
	lines = append(lines, "--- 2. Alerts Summary ---")
	for _, a := range alerts {
		lines = append(lines, fmt.Sprintf("#%d [%s/%s] status=%s user=%d token=%d %s",
			a.Id, a.AlertType, a.Severity, a.Status, a.TargetUserId, a.TargetTokenId, asciiSafePDF(a.Summary)))
	}
	lines = append(lines, "--- 3. Recent Audited Events ---")
	for _, ev := range events {
		lines = append(lines, fmt.Sprintf("%s %s model=%s sync=%s async=%s risk=%s",
			ev.EventId, asciiSafePDF(ev.Username), asciiSafePDF(ev.ModelName), ev.SyncDecision, ev.AsyncDecision, ev.RiskLevel))
	}
	lines = append(lines, "--- 4. Secondary Admin Access Trail ---")
	for _, l := range adminLogs {
		lines = append(lines, fmt.Sprintf("%s u=%d %s: %s",
			time.Unix(l.CreatedAt, 0).Format("2006-01-02 15:04"), l.UserId, l.Action, asciiSafePDF(l.Content)))
	}
	lines = append(lines, "",
		"Note: this PDF uses the built-in Helvetica font; non-ASCII characters are",
		"replaced with '?'. Use the HTML export for full Unicode text. This file is",
		"a point-in-time snapshot, not WORM storage.")

	return renderSimpleTextPDF(lines), nil
}

func asciiSafePDF(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 32 && r <= 126:
			b.WriteRune(r)
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		default:
			b.WriteByte('?')
		}
	}
	res := b.String()
	if len(res) > 96 {
		return res[:93] + "..."
	}
	return res
}

func escapePDFString(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `(`, `\(`, `)`, `\)`)
	return r.Replace(s)
}

func renderSimpleTextPDF(lines []string) []byte {
	const linesPerPage = 44
	var pageStreams []string
	for i := 0; i < len(lines); i += linesPerPage {
		end := min(i+linesPerPage, len(lines))
		var stream strings.Builder
		stream.WriteString("BT\n/F1 10 Tf\n40 760 Td\n15 TL\n")
		for idx, line := range lines[i:end] {
			if idx > 0 {
				stream.WriteString("T*\n")
			}
			fmt.Fprintf(&stream, "(%s) Tj\n", escapePDFString(line))
		}
		stream.WriteString("ET\n")
		pageStreams = append(pageStreams, stream.String())
	}
	if len(pageStreams) == 0 {
		pageStreams = []string{"BT\n/F1 10 Tf\n40 760 Td\n(Empty Report) Tj\nET\n"}
	}

	var objects []string
	// 1: Catalog, 2: Pages, 3: Font Helvetica
	var pageObjNums []int
	nextObj := 4
	var pageObjects []string
	for _, ps := range pageStreams {
		pageObjNum := nextObj
		contentObjNum := nextObj + 1
		nextObj += 2
		pageObjNums = append(pageObjNums, pageObjNum)
		pageObjects = append(pageObjects,
			fmt.Sprintf("%d 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>\nendobj\n", pageObjNum, contentObjNum),
			fmt.Sprintf("%d 0 obj\n<< /Length %d >>\nstream\n%sendstream\nendobj\n", contentObjNum, len(ps), ps),
		)
	}
	var kids strings.Builder
	for _, n := range pageObjNums {
		fmt.Fprintf(&kids, "%d 0 R ", n)
	}
	objects = append(objects,
		"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
		fmt.Sprintf("2 0 obj\n<< /Type /Pages /Kids [ %s] /Count %d >>\nendobj\n", kids.String(), len(pageObjNums)),
		"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
	)
	objects = append(objects, pageObjects...)

	var pdf strings.Builder
	pdf.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objects)+1)
	for i, obj := range objects {
		offsets[i+1] = pdf.Len()
		pdf.WriteString(obj)
	}
	xrefOffset := pdf.Len()
	fmt.Fprintf(&pdf, "xref\n0 %d\n0000000000 65535 f \n", len(objects)+1)
	for i := 1; i <= len(objects); i++ {
		fmt.Fprintf(&pdf, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&pdf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, xrefOffset)
	return []byte(pdf.String())
}
