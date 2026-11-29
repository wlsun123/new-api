package modelaudit

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/QuantumNous/new-api/common"
)

const currentCryptoKeyVersion = 1

func deriveMasterKey() []byte {
	raw := strings.TrimSpace(os.Getenv("MODEL_AUDIT_MASTER_KEY"))
	if raw == "" {
		raw = common.CryptoSecret
	}
	if raw == "" {
		raw = "new-api-model-audit-default-key"
	}
	sum := sha256.Sum256([]byte("model_audit:" + raw))
	return sum[:]
}

// EncryptBytes encrypts plaintext using AES-256-GCM with a random 12-byte nonce.
func EncryptBytes(plaintext []byte) ([]byte, int, error) {
	if len(plaintext) == 0 {
		return nil, currentCryptoKeyVersion, nil
	}
	block, err := aes.NewCipher(deriveMasterKey())
	if err != nil {
		return nil, 0, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, 0, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, 0, err
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, nil)
	return sealed, currentCryptoKeyVersion, nil
}

// DecryptBytes decrypts AES-256-GCM ciphertext produced by EncryptBytes.
func DecryptBytes(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, nil
	}
	block, err := aes.NewCipher(deriveMasterKey())
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}
	nonce, payload := ciphertext[:nonceSize], ciphertext[nonceSize:]
	return gcm.Open(nil, nonce, payload, nil)
}

// EncryptPayloadString encodes encrypted payload bytes as "v<ver>:<base64>".
func EncryptPayloadString(plaintext []byte) (string, int, error) {
	if len(plaintext) == 0 {
		return "", currentCryptoKeyVersion, nil
	}
	sealed, ver, err := EncryptBytes(plaintext)
	if err != nil {
		return "", 0, err
	}
	return fmt.Sprintf("v%d:%s", ver, base64.StdEncoding.EncodeToString(sealed)), ver, nil
}

// DecryptPayloadString decrypts a string created by EncryptPayloadString.
func DecryptPayloadString(encoded string) ([]byte, error) {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return nil, nil
	}
	verPart, b64, ok := strings.Cut(encoded, ":")
	if !ok || !strings.HasPrefix(verPart, "v") {
		return nil, errors.New("invalid encrypted payload format")
	}
	if _, err := strconv.Atoi(strings.TrimPrefix(verPart, "v")); err != nil {
		return nil, errors.New("invalid payload key version")
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	return DecryptBytes(raw)
}
