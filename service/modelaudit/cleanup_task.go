package modelaudit

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/bytedance/gopkg/util/gopool"
)

const (
	defaultEventRetentionDays = 90
	defaultCleanupInterval    = time.Hour
)

var maintenanceOnce sync.Once

// StartMaintenanceTasks starts periodic artifact/event TTL cleanup and optional
// compliance report digest emails on the master node.
func StartMaintenanceTasks(ctx context.Context) {
	if !common.IsMasterNode {
		return
	}
	maintenanceOnce.Do(func() {
		gopool.Go(func() {
			runMaintenanceLoop(ctx)
		})
	})
}

func runMaintenanceLoop(ctx context.Context) {
	ticker := time.NewTicker(defaultCleanupInterval)
	defer ticker.Stop()

	lastDigest := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			settings := model.GetModelAuditSettings()
			if settings.AutoCleanupEnabled {
				_, _, _ = RunTTLCleanupDetailed(ctx, now.Unix())
			}
			digestHours := settings.ReportDigestHours
			if digestHours <= 0 {
				digestHours = 24
			}
			if settings.ReportDigestEnabled && strings.TrimSpace(settings.ReportDigestEmail) != "" && GetSystemEmailStatus().Configured {
				if now.Sub(lastDigest) >= time.Duration(digestHours)*time.Hour {
					if htmlReport, err := BuildComplianceReportHTML(digestHours); err == nil {
						if recipients, parseErr := model.ParseModelAuditEmailList(settings.ReportDigestEmail); parseErr == nil {
							for _, addr := range recipients {
								_ = common.SendEmail("[Model Audit] Scheduled Compliance Digest", addr, htmlReport)
							}
						}
						lastDigest = now
					}
				}
			}
		}
	}
}

// RunTTLCleanupOnce removes expired artifact blobs and expired relational log events.
func RunTTLCleanupOnce(ctx context.Context, nowUnix int64) (int, error) {
	removedArtifacts, _, err := RunTTLCleanupDetailed(ctx, nowUnix)
	return removedArtifacts, err
}

// RunTTLCleanupDetailed removes expired artifact blobs and expired relational log events,
// returning counts for both artifacts/blobs and log events removed.
// ClickHouse event retention is enforced by the audit-specific MergeTree TTL clause.
func RunTTLCleanupDetailed(ctx context.Context, nowUnix int64) (int, int64, error) {
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	removedArtifacts, err := CleanupExpiredArtifacts(ctx, nowUnix, GetArtifactStore())
	if err != nil {
		return removedArtifacts, 0, err
	}
	var removedEvents int64
	if model.LOG_DB != nil && !common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		settings := model.GetModelAuditSettings()
		retentionDays := settings.EventRetentionDays
		if retentionDays <= 0 {
			retentionDays = defaultEventRetentionDays
		}
		cutoff := nowUnix - int64(retentionDays)*86400
		res := model.LOG_DB.Where("created_at > 0 AND created_at < ?", cutoff).Delete(&model.ModelAuditEvent{})
		if res.Error != nil {
			return removedArtifacts, 0, res.Error
		}
		removedEvents = res.RowsAffected
	}
	return removedArtifacts, removedEvents, nil
}
