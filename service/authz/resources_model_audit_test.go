package authz

import "testing"

func TestModelAuditResourceRegistration(t *testing.T) {
	var found *ResourceDefinition
	for _, def := range Catalog() {
		if def.Resource == ResourceModelAudit {
			copied := def
			found = &copied
			break
		}
	}
	if found == nil {
		t.Fatalf("expected resource %q to be registered in Catalog()", ResourceModelAudit)
	}
	if len(found.Actions) != 4 {
		t.Fatalf("expected 4 actions on %q, got %d", ResourceModelAudit, len(found.Actions))
	}
	for _, act := range found.Actions {
		if act.Action == ActionModelAuditPayloadRead && len(act.DefaultRoles) != 0 {
			t.Fatalf("expected payload_read to have no default roles for least-privilege isolation, got %v", act.DefaultRoles)
		}
	}
}
