package modelaudit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/QuantumNous/new-api/model"
)

const (
	defaultArtifactDir       = "./data/model_audit_artifacts"
	defaultMaxArtifactDiskMB = 10240 // 10 GiB default disk watermark
)

// ArtifactStore abstracts encrypted blob storage (local encrypted volume or S3/MinIO/OSS).
type ArtifactStore interface {
	Backend() string
	Put(ctx context.Context, sha256Hex string, plaintext []byte) (objectKey string, keyVersion int, err error)
	Get(ctx context.Context, objectKey string) ([]byte, error)
	Delete(ctx context.Context, objectKey string) error
}

// LocalFSStore stores AES-256-GCM encrypted blobs on local disk with disk-watermark eviction.
type LocalFSStore struct {
	mu       sync.Mutex
	rootDir  string
	maxBytes int64
}

var (
	defaultStoreOnce sync.Once
	defaultStore     ArtifactStore
)

func GetArtifactStore() ArtifactStore {
	defaultStoreOnce.Do(func() {
		dir := strings.TrimSpace(os.Getenv("MODEL_AUDIT_ARTIFACT_DIR"))
		if dir == "" {
			dir = defaultArtifactDir
		}
		maxMB := defaultMaxArtifactDiskMB
		if raw := strings.TrimSpace(os.Getenv("MODEL_AUDIT_MAX_DISK_MB")); raw != "" {
			if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
				maxMB = parsed
			}
		}
		defaultStore = NewLocalFSStore(dir, int64(maxMB)<<20)
	})
	return defaultStore
}

func NewLocalFSStore(rootDir string, maxBytes int64) *LocalFSStore {
	return &LocalFSStore{
		rootDir:  rootDir,
		maxBytes: maxBytes,
	}
}

func (s *LocalFSStore) Backend() string { return "local" }

func (s *LocalFSStore) objectPath(objectKey string) (string, error) {
	cleaned := filepath.Clean(objectKey)
	if cleaned == "." || cleaned == ".." || filepath.IsAbs(cleaned) || strings.HasPrefix(cleaned, "..") {
		return "", errors.New("invalid object key")
	}
	return filepath.Join(s.rootDir, cleaned), nil
}

func (s *LocalFSStore) Put(_ context.Context, sha256Hex string, plaintext []byte) (string, int, error) {
	if len(sha256Hex) < 4 {
		return "", 0, errors.New("invalid sha256 digest")
	}
	sealed, ver, err := EncryptBytes(plaintext)
	if err != nil {
		return "", 0, err
	}
	key := filepath.ToSlash(filepath.Join(sha256Hex[:2], sha256Hex[2:4], sha256Hex+".enc"))
	fullPath, err := s.objectPath(key)
	if err != nil {
		return "", 0, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, statErr := os.Stat(fullPath); statErr == nil {
		return key, ver, nil
	}
	if s.maxBytes > 0 {
		s.enforceWatermark(int64(len(sealed)))
	}
	if err := os.MkdirAll(filepath.Dir(fullPath), 0o750); err != nil {
		return "", 0, err
	}
	if err := os.WriteFile(fullPath, sealed, 0o600); err != nil {
		return "", 0, err
	}
	return key, ver, nil
}

func (s *LocalFSStore) Get(_ context.Context, objectKey string) ([]byte, error) {
	fullPath, err := s.objectPath(objectKey)
	if err != nil {
		return nil, err
	}
	sealed, err := os.ReadFile(fullPath)
	if err != nil {
		return nil, err
	}
	return DecryptBytes(sealed)
}

func (s *LocalFSStore) Delete(_ context.Context, objectKey string) error {
	fullPath, err := s.objectPath(objectKey)
	if err != nil {
		return err
	}
	err = os.Remove(fullPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

type diskEntry struct {
	path    string
	size    int64
	modUnix int64
}

func (s *LocalFSStore) enforceWatermark(incomingBytes int64) {
	var total int64
	var files []diskEntry
	_ = filepath.WalkDir(s.rootDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d == nil || d.IsDir() {
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil {
			return nil
		}
		total += info.Size()
		files = append(files, diskEntry{
			path:    path,
			size:    info.Size(),
			modUnix: info.ModTime().UnixNano(),
		})
		return nil
	})
	if total+incomingBytes <= s.maxBytes {
		return
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i].modUnix < files[j].modUnix
	})
	for _, f := range files {
		if total+incomingBytes <= s.maxBytes {
			break
		}
		if err := os.Remove(f.path); err == nil {
			total -= f.size
		}
	}
}

// CleanupExpiredArtifacts deletes expired artifact links and unreferenced expired blobs.
func CleanupExpiredArtifacts(ctx context.Context, now int64, store ArtifactStore) (int, error) {
	if model.DB == nil {
		return 0, nil
	}
	if store == nil {
		store = GetArtifactStore()
	}
	if err := model.DB.Where("expires_at > 0 AND expires_at < ?", now).Delete(&model.ModelAuditArtifact{}).Error; err != nil {
		return 0, fmt.Errorf("delete expired artifacts: %w", err)
	}
	var expiredBlobs []model.ModelAuditBlob
	if err := model.DB.Where("max_expires_at > 0 AND max_expires_at < ?", now).Find(&expiredBlobs).Error; err != nil {
		return 0, err
	}
	removed := 0
	for _, blob := range expiredBlobs {
		var refCount int64
		if err := model.DB.Model(&model.ModelAuditArtifact{}).Where("sha256 = ?", blob.Sha256).Count(&refCount).Error; err != nil || refCount > 0 {
			continue
		}
		if err := store.Delete(ctx, blob.ObjectKey); err != nil {
			continue
		}
		if err := model.DB.Where("sha256 = ?", blob.Sha256).Delete(&model.ModelAuditBlob{}).Error; err == nil {
			removed++
		}
	}
	return removed, nil
}
