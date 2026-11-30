package modelaudit

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWordlistPackageSignatureBindsContentAndKey(t *testing.T) {
	t.Setenv("MODEL_AUDIT_MASTER_KEY", "test-master-key")
	original := []byte(`[{"name":"custom.terms","entries_text":"alpha"}]`)

	signature, err := WordlistPackageSignature(original)
	require.NoError(t, err)
	require.NotEmpty(t, signature)

	repeated, err := WordlistPackageSignature(original)
	require.NoError(t, err)
	assert.Equal(t, signature, repeated, "signature must be deterministic for the same key and payload")

	tampered, err := WordlistPackageSignature([]byte(`[{"name":"custom.terms","entries_text":"beta"}]`))
	require.NoError(t, err)
	assert.NotEqual(t, signature, tampered, "editing the package must invalidate the signature")

	t.Setenv("MODEL_AUDIT_MASTER_KEY", "rotated-master-key")
	rotated, err := WordlistPackageSignature(original)
	require.NoError(t, err)
	assert.NotEqual(t, signature, rotated, "another installation key must not verify the package")
}
