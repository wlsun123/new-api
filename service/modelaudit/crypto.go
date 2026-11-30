package modelaudit

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	defaultCryptoKeyVersion   = 1
	OptionKeyModelAuditMaster = "ModelAuditMasterKey"
)

var (
	masterKeyMu     sync.Mutex
	cachedMasterDB  *gorm.DB
	cachedMasterKey string

	// currentCryptoKeyVersion is the version stamped on new ciphertext.
	// Operators roll keys by bumping MODEL_AUDIT_MASTER_KEY_VERSION and moving
	// the previous secret into MODEL_AUDIT_MASTER_KEY_PREVIOUS.
	currentCryptoKeyVersion = resolveCryptoKeyVersion()
)

func resolveCryptoKeyVersion() int {
	if raw := strings.TrimSpace(os.Getenv("MODEL_AUDIT_MASTER_KEY_VERSION")); raw != "" {
		if version, err := strconv.Atoi(raw); err == nil && version > 0 {
			return version
		}
	}
	return defaultCryptoKeyVersion
}

func hashMasterSecret(raw string) []byte {
	sum := sha256.Sum256([]byte("model_audit:" + raw))
	return sum[:]
}

func readPersistedMasterKey() string {
	db := model.DB
	if db == nil {
		return ""
	}
	masterKeyMu.Lock()
	defer masterKeyMu.Unlock()
	if cachedMasterDB == db && cachedMasterKey != "" {
		return cachedMasterKey
	}
	var opt model.Option
	if err := db.Where(&model.Option{Key: OptionKeyModelAuditMaster}).First(&opt).Error; err != nil {
		return ""
	}
	value := strings.TrimSpace(opt.Value)
	if value == "" {
		return ""
	}
	cachedMasterDB = db
	cachedMasterKey = value
	return cachedMasterKey
}

func loadOrCreatePersistedMasterKey() string {
	if persisted := readPersistedMasterKey(); persisted != "" {
		return persisted
	}
	db := model.DB
	if db == nil {
		return ""
	}
	masterKeyMu.Lock()
	defer masterKeyMu.Unlock()

	// Re-check under the lock in case another goroutine just created the key.
	var opt model.Option
	if err := db.Where(&model.Option{Key: OptionKeyModelAuditMaster}).First(&opt).Error; err == nil && strings.TrimSpace(opt.Value) != "" {
		cachedMasterDB = db
		cachedMasterKey = strings.TrimSpace(opt.Value)
		return cachedMasterKey
	}

	rawBytes := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, rawBytes); err != nil {
		return ""
	}
	generated := hex.EncodeToString(rawBytes)
	_ = db.Clauses(clause.OnConflict{DoNothing: true}).Create(&model.Option{
		Key:   OptionKeyModelAuditMaster,
		Value: generated,
	}).Error

	var stored model.Option
	if err := db.Where(&model.Option{Key: OptionKeyModelAuditMaster}).First(&stored).Error; err == nil && strings.TrimSpace(stored.Value) != "" {
		cachedMasterDB = db
		cachedMasterKey = strings.TrimSpace(stored.Value)
		return cachedMasterKey
	}
	return generated
}

func configuredMasterSecret() string {
	if raw := strings.TrimSpace(os.Getenv("MODEL_AUDIT_MASTER_KEY")); raw != "" {
		return raw
	}
	if strings.TrimSpace(os.Getenv("CRYPTO_SECRET")) != "" || strings.TrimSpace(os.Getenv("SESSION_SECRET")) != "" {
		if raw := strings.TrimSpace(common.CryptoSecret); raw != "" {
			return raw
		}
	}
	return ""
}

// previousMasterSecrets reads MODEL_AUDIT_MASTER_KEY_PREVIOUS, a comma-,
// semicolon-, or newline-separated list of secrets from earlier key versions.
// Entries may optionally carry a "<version>:" prefix, which is stripped.
func previousMasterSecrets() []string {
	raw := strings.TrimSpace(os.Getenv("MODEL_AUDIT_MASTER_KEY_PREVIOUS"))
	if raw == "" {
		return nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n'
	})
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		secret := strings.TrimSpace(part)
		if idx := strings.Index(secret, ":"); idx > 0 {
			if _, err := strconv.Atoi(secret[:idx]); err == nil {
				secret = strings.TrimSpace(secret[idx+1:])
			}
		}
		if secret != "" {
			out = append(out, secret)
		}
	}
	return out
}

// currentMasterKey returns the key for new ciphertext. It prefers an
// operator-provided secret, then the persisted per-install key. There is no
// hardcoded fallback: without key material, encryption fails rather than
// silently producing recoverable ciphertext.
func currentMasterKey() ([]byte, error) {
	if secret := configuredMasterSecret(); secret != "" {
		return hashMasterSecret(secret), nil
	}
	if persisted := loadOrCreatePersistedMasterKey(); persisted != "" {
		return hashMasterSecret(persisted), nil
	}
	return nil, errors.New("model audit master key is unavailable (set MODEL_AUDIT_MASTER_KEY or configure the database)")
}

// masterKeyCandidates returns every key decryption should try: the current
// key, configured previous keys, and the persisted per-install key that may
// hold data written before a rotation.
func masterKeyCandidates() [][]byte {
	var keys [][]byte
	seen := make(map[string]struct{})
	add := func(secret string) {
		secret = strings.TrimSpace(secret)
		if secret == "" {
			return
		}
		if _, dup := seen[secret]; dup {
			return
		}
		seen[secret] = struct{}{}
		keys = append(keys, hashMasterSecret(secret))
	}
	add(configuredMasterSecret())
	for _, secret := range previousMasterSecrets() {
		add(secret)
	}
	add(readPersistedMasterKey())
	return keys
}

func encryptWithKey(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func decryptWithKey(key, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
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

// EncryptBytes encrypts plaintext using AES-256-GCM with a random 12-byte nonce.
func EncryptBytes(plaintext []byte) ([]byte, int, error) {
	if len(plaintext) == 0 {
		return nil, currentCryptoKeyVersion, nil
	}
	key, err := currentMasterKey()
	if err != nil {
		return nil, 0, err
	}
	sealed, err := encryptWithKey(key, plaintext)
	if err != nil {
		return nil, 0, err
	}
	return sealed, currentCryptoKeyVersion, nil
}

// DecryptBytes decrypts AES-256-GCM ciphertext produced by EncryptBytes with
// any candidate key, so data written before a key rotation remains readable.
func DecryptBytes(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, nil
	}
	keys := masterKeyCandidates()
	if len(keys) == 0 {
		return nil, errors.New("model audit master key is unavailable (set MODEL_AUDIT_MASTER_KEY or configure the database)")
	}
	var lastErr error
	for _, key := range keys {
		plain, err := decryptWithKey(key, ciphertext)
		if err == nil {
			return plain, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("decrypt model audit data: %w", lastErr)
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

// EncodePayloadString either encrypts ("v1:...") or stores plaintext ("plain:...")
// according to the EncryptStoredData setting.
func EncodePayloadString(plaintext []byte, encrypt bool) (string, int, error) {
	if len(plaintext) == 0 {
		if encrypt {
			return "", currentCryptoKeyVersion, nil
		}
		return "", 0, nil
	}
	if !encrypt {
		return "plain:" + string(plaintext), 0, nil
	}
	return EncryptPayloadString(plaintext)
}

// DecryptPayloadString decrypts a string created by EncryptPayloadString or EncodePayloadString.
func DecryptPayloadString(encoded string) ([]byte, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return nil, nil
	}
	if rawPlain, isPlain := strings.CutPrefix(trimmed, "plain:"); isPlain {
		return []byte(rawPlain), nil
	}
	verPart, b64, ok := strings.Cut(trimmed, ":")
	if !ok || !strings.HasPrefix(verPart, "v") {
		return nil, errors.New("invalid encrypted payload format")
	}
	version, err := strconv.Atoi(strings.TrimPrefix(verPart, "v"))
	if err != nil || version <= 0 {
		return nil, errors.New("invalid payload key version")
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	return DecryptBytes(raw)
}
