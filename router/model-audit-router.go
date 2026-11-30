package router

import (
	"net/http"

	"github.com/QuantumNous/new-api/controller"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/service/authz"
	"github.com/gin-gonic/gin"
)

// registerModelAuditRoutes mounts the standalone /api/model-audit management
// routes guarded by dedicated Casbin model_audit permissions.
func registerModelAuditRoutes(apiRouter *gin.RouterGroup) {
	auditGroup := apiRouter.Group("/model-audit")
	auditGroup.Use(middleware.DisableCache(), middleware.AdminAuth())
	{
		handlePermissionRoute(auditGroup, http.MethodGet, "/settings", authz.ModelAuditRead, controller.GetModelAuditSettings)
		handlePermissionRoute(auditGroup, http.MethodPut, "/settings", authz.ModelAuditWrite, controller.UpdateModelAuditSettings)
		handlePermissionRoute(auditGroup, http.MethodPost, "/settings/test-alert", authz.ModelAuditWrite, controller.TestModelAuditAlertOutbound)
		handlePermissionRoute(auditGroup, http.MethodPost, "/maintenance/cleanup", authz.ModelAuditWrite, controller.TriggerModelAuditCleanup)

		handlePermissionRoute(auditGroup, http.MethodGet, "/policies", authz.ModelAuditRead, controller.GetModelAuditPolicies)
		handlePermissionRoute(auditGroup, http.MethodPost, "/policies", authz.ModelAuditWrite, controller.CreateModelAuditPolicy)
		handlePermissionRoute(auditGroup, http.MethodPut, "/policies/:id", authz.ModelAuditWrite, controller.UpdateModelAuditPolicy)
		handlePermissionRoute(auditGroup, http.MethodDelete, "/policies/:id", authz.ModelAuditWrite, controller.DeleteModelAuditPolicy)

		handlePermissionRoute(auditGroup, http.MethodGet, "/rules", authz.ModelAuditRead, controller.GetModelAuditRules)
		handlePermissionRoute(auditGroup, http.MethodPost, "/rules", authz.ModelAuditWrite, controller.CreateModelAuditRule)
		handlePermissionRoute(auditGroup, http.MethodPut, "/rules/:id", authz.ModelAuditWrite, controller.UpdateModelAuditRule)
		handlePermissionRoute(auditGroup, http.MethodDelete, "/rules/:id", authz.ModelAuditWrite, controller.DeleteModelAuditRule)

		handlePermissionRoute(auditGroup, http.MethodGet, "/wordlists", authz.ModelAuditRead, controller.GetModelAuditWordlists)
		handlePermissionRoute(auditGroup, http.MethodGet, "/wordlists/export", authz.ModelAuditRead, controller.ExportModelAuditWordlists)
		handlePermissionRoute(auditGroup, http.MethodPost, "/wordlists/import", authz.ModelAuditWrite, controller.ImportModelAuditWordlists)
		handlePermissionRoute(auditGroup, http.MethodPost, "/wordlists", authz.ModelAuditWrite, controller.CreateModelAuditWordlist)
		handlePermissionRoute(auditGroup, http.MethodPut, "/wordlists/:id", authz.ModelAuditWrite, controller.UpdateModelAuditWordlist)
		handlePermissionRoute(auditGroup, http.MethodDelete, "/wordlists/:id", authz.ModelAuditWrite, controller.DeleteModelAuditWordlist)

		handlePermissionRoute(auditGroup, http.MethodGet, "/effective-policy", authz.ModelAuditRead, controller.GetEffectiveModelAuditPolicy)
		handlePermissionRoute(auditGroup, http.MethodPost, "/dry-run", authz.ModelAuditWrite, controller.DryRunModelAudit)

		handlePermissionRoute(auditGroup, http.MethodGet, "/overview", authz.ModelAuditRead, controller.GetModelAuditOverview)
		handlePermissionRoute(auditGroup, http.MethodGet, "/metrics", authz.ModelAuditRead, controller.GetModelAuditPrometheusMetrics)
		handlePermissionRoute(auditGroup, http.MethodGet, "/events", authz.ModelAuditRead, controller.GetModelAuditEvents)
		handlePermissionRoute(auditGroup, http.MethodGet, "/data-lookup", authz.ModelAuditRead, controller.GetModelAuditDataLookup)
		handlePermissionRoute(auditGroup, http.MethodGet, "/events/:id/payload", authz.ModelAuditPayloadRead, controller.GetModelAuditEventPayload)
		handlePermissionRoute(auditGroup, http.MethodGet, "/artifacts/:id", authz.ModelAuditPayloadRead, controller.DownloadModelAuditArtifact)

		handlePermissionRoute(auditGroup, http.MethodGet, "/alerts", authz.ModelAuditAlertManage, controller.GetModelAuditAlerts)
		handlePermissionRoute(auditGroup, http.MethodPatch, "/alerts/:id", authz.ModelAuditAlertManage, controller.UpdateModelAuditAlert)
		handlePermissionRoute(auditGroup, http.MethodPost, "/alerts/:id/action", authz.ModelAuditAlertManage, controller.ActionModelAuditAlert)
		handlePermissionRoute(auditGroup, http.MethodPost, "/reports/export", authz.ModelAuditAlertManage, controller.ExportModelAuditReport)

		handlePermissionRoute(auditGroup, http.MethodGet, "/presets", authz.ModelAuditRead, controller.GetModelAuditPresets)
		handlePermissionRoute(auditGroup, http.MethodPost, "/presets/:key/apply", authz.ModelAuditWrite, controller.ApplyModelAuditPreset)
	}
}
