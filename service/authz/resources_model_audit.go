package authz

const (
	ResourceModelAudit = "model_audit"

	ActionModelAuditPayloadRead = "payload_read"
	ActionModelAuditAlertManage = "alert_manage"
)

var (
	ModelAuditRead        = Permission{Resource: ResourceModelAudit, Action: ActionRead}
	ModelAuditWrite       = Permission{Resource: ResourceModelAudit, Action: ActionWrite}
	ModelAuditPayloadRead = Permission{Resource: ResourceModelAudit, Action: ActionModelAuditPayloadRead}
	ModelAuditAlertManage = Permission{Resource: ResourceModelAudit, Action: ActionModelAuditAlertManage}
)

func init() {
	RegisterResource(ResourceDefinition{
		Resource: ResourceModelAudit,
		LabelKey: "Model Audit System",
		Actions: []ActionDefinition{
			{
				Action:         ActionRead,
				LabelKey:       "View model audit overview and events",
				DescriptionKey: "View risk dashboard, masked audit event summaries, and effective policy inspection.",
				DefaultRoles:   []string{BuiltInRoleAdmin},
			},
			{
				Action:         ActionWrite,
				LabelKey:       "Manage model audit policies and rules",
				DescriptionKey: "Create or modify model audit policies, exemptions, rules, wordlists, and group binding mode.",
				DefaultRoles:   []string{BuiltInRoleAdmin},
			},
			{
				Action:         ActionModelAuditPayloadRead,
				LabelKey:       "Decrypt audit payloads and attachments",
				DescriptionKey: "View decrypted raw prompts, responses, and multimodal attachments. Every access is recorded in Audit Logs.",
				// Intentionally omitted from DefaultRoles so ordinary admins cannot read raw prompts by default.
			},
			{
				Action:         ActionModelAuditAlertManage,
				LabelKey:       "Manage model audit alerts and reports",
				DescriptionKey: "Acknowledge alerts, mark false positives, freeze tokens, and export compliance reports.",
				DefaultRoles:   []string{BuiltInRoleAdmin},
			},
		},
	})
}
