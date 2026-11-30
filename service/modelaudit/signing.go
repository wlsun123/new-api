package modelaudit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// WordlistPackageSignature returns an HMAC-SHA256 over an exported wordlist
// package, keyed by the model-audit master key.
//
// A plain SHA-256 checksum only detects accidental corruption: anyone who can
// edit the package can also recompute the checksum. The HMAC binds the package
// to this installation's key, so an import can reject a forged or transplanted
// package unless the operator also knows the server's key material.
func WordlistPackageSignature(raw []byte) (string, error) {
	key, err := currentMasterKey()
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(raw)
	return hex.EncodeToString(mac.Sum(nil)), nil
}
