package modelaudit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

const (
	defaultArtifactDir       = "./data/model_audit_artifacts"
	defaultMaxArtifactDiskMB = 10240 // 10 GiB default disk watermark
	emptyPayloadSHA256       = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	// Health/overview endpoints used to walk the artifact directory on every
	// request. Cache the size briefly; exact totals are not needed for a gauge.
	artifactDiskStatsTTL = 30 * time.Second
)

// ArtifactStore abstracts encrypted/plaintext blob storage (local volume or S3/MinIO/OSS).
type ArtifactStore interface {
	Backend() string
	Put(ctx context.Context, sha256Hex string, plaintext []byte) (objectKey string, keyVersion int, err error)
	Get(ctx context.Context, objectKey string) ([]byte, error)
	Delete(ctx context.Context, objectKey string) error
}

// PlaintextAwareStore optionally chooses encrypted (.enc) vs unencrypted (.raw) blob persistence.
type PlaintextAwareStore interface {
	ArtifactStore
	PutWithEncryption(ctx context.Context, sha256Hex string, plaintext []byte, encrypt bool) (objectKey string, keyVersion int, err error)
}

// PresignCapableStore optionally issues short-lived download URLs for S3 objects.
type PresignCapableStore interface {
	PresignGetURL(ctx context.Context, objectKey string, ttl time.Duration) (string, error)
}

type SystemHealthSnapshot struct {
	StorageBackend    string               `json:"storage_backend"`
	QueueBackend      string               `json:"queue_backend"`
	DiskUsedBytes     int64                `json:"disk_used_bytes"`
	DiskMaxBytes      int64                `json:"disk_max_bytes"`
	DiskUsageRatio    float64              `json:"disk_usage_ratio"`
	DiskWatermarkWarn bool                 `json:"disk_watermark_warn"`
	Metrics           AuditMetricsSnapshot `json:"metrics"`
}

func BuildSystemHealth() SystemHealthSnapshot {
	store := GetArtifactStore()
	snap := SystemHealthSnapshot{
		StorageBackend: store.Backend(),
		QueueBackend:   DefaultAsyncQueue().Backend(),
		Metrics:        DefaultMetrics().Snapshot(),
	}
	if local, ok := store.(*LocalFSStore); ok {
		used, maxB := local.DiskStats()
		snap.DiskUsedBytes = used
		snap.DiskMaxBytes = maxB
		if maxB > 0 {
			snap.DiskUsageRatio = float64(used) / float64(maxB)
			snap.DiskWatermarkWarn = snap.DiskUsageRatio >= 0.85
		}
	}
	return snap
}

// LocalFSStore stores AES-256-GCM encrypted blobs on local disk with disk-watermark eviction.
type LocalFSStore struct {
	mu       sync.Mutex
	rootDir  string
	maxBytes int64

	diskMu     sync.Mutex
	diskUsed   int64
	diskCached time.Time
}

var (
	defaultStoreOnce sync.Once
	defaultStore     ArtifactStore
)

func GetArtifactStore() ArtifactStore {
	defaultStoreOnce.Do(func() {
		backend := strings.ToLower(strings.TrimSpace(os.Getenv("MODEL_AUDIT_ARTIFACT_BACKEND")))
		if backend == "s3" {
			if s3Cfg, ok := loadS3ConfigFromEnv(); ok {
				defaultStore = NewS3Store(s3Cfg)
				return
			}
		}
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

func (s *LocalFSStore) DiskStats() (usedBytes int64, maxBytes int64) {
	s.diskMu.Lock()
	defer s.diskMu.Unlock()
	if !s.diskCached.IsZero() && time.Since(s.diskCached) < artifactDiskStatsTTL {
		return s.diskUsed, s.maxBytes
	}
	usedBytes = 0
	_ = filepath.WalkDir(s.rootDir, func(_ string, d os.DirEntry, err error) error {
		if err != nil || d == nil || d.IsDir() {
			return nil
		}
		if info, infoErr := d.Info(); infoErr == nil {
			usedBytes += info.Size()
		}
		return nil
	})
	s.diskUsed = usedBytes
	s.diskCached = time.Now()
	return usedBytes, s.maxBytes
}

func (s *LocalFSStore) objectPath(objectKey string) (string, error) {
	cleaned := filepath.Clean(objectKey)
	if cleaned == "." || cleaned == ".." || filepath.IsAbs(cleaned) || strings.HasPrefix(cleaned, "..") {
		return "", errors.New("invalid object key")
	}
	return filepath.Join(s.rootDir, cleaned), nil
}

func (s *LocalFSStore) Put(ctx context.Context, sha256Hex string, plaintext []byte) (string, int, error) {
	return s.PutWithEncryption(ctx, sha256Hex, plaintext, true)
}

func (s *LocalFSStore) PutWithEncryption(_ context.Context, sha256Hex string, plaintext []byte, encrypt bool) (string, int, error) {
	if len(sha256Hex) < 4 {
		return "", 0, errors.New("invalid sha256 digest")
	}
	payload := plaintext
	ver := 0
	ext := ".raw"
	if encrypt {
		var err error
		payload, ver, err = EncryptBytes(plaintext)
		if err != nil {
			return "", 0, err
		}
		ext = ".enc"
	}
	key := filepath.ToSlash(filepath.Join(sha256Hex[:2], sha256Hex[2:4], sha256Hex+ext))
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
		s.enforceWatermark(int64(len(payload)))
	}
	if err := os.MkdirAll(filepath.Dir(fullPath), 0o750); err != nil {
		return "", 0, err
	}
	// Write through a temp file so a crash never leaves a half-written blob.
	tmp, err := os.CreateTemp(filepath.Dir(fullPath), ".upload-*")
	if err != nil {
		return "", 0, err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(payload); err != nil {
		cleanup()
		return "", 0, err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return "", 0, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", 0, err
	}
	if err := os.Rename(tmpName, fullPath); err != nil {
		_ = os.Remove(tmpName)
		// Another process may have written the same content-addressed blob.
		if _, statErr := os.Stat(fullPath); statErr == nil {
			return key, ver, nil
		}
		return "", 0, err
	}
	return key, ver, nil
}

func (s *LocalFSStore) Get(_ context.Context, objectKey string) ([]byte, error) {
	fullPath, err := s.objectPath(objectKey)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(fullPath)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(objectKey, ".raw") {
		return data, nil
	}
	return DecryptBytes(data)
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
	referenced := referencedLocalObjectKeys()
	sort.Slice(files, func(i, j int) bool {
		return files[i].modUnix < files[j].modUnix
	})
	for _, f := range files {
		if total+incomingBytes <= s.maxBytes {
			break
		}
		rel, err := filepath.Rel(s.rootDir, f.path)
		if err != nil {
			continue
		}
		// Never evict a blob that an artifact row still references; doing so
		// would silently break a retained compliance artifact.
		if _, ok := referenced[filepath.ToSlash(rel)]; ok {
			continue
		}
		if err := os.Remove(f.path); err == nil {
			total -= f.size
		}
	}
	if total+incomingBytes > s.maxBytes {
		common.SysError(common.LogText("model audit artifact store is above its disk watermark but every remaining blob is referenced"))
	}
}

func referencedLocalObjectKeys() map[string]struct{} {
	refs := make(map[string]struct{})
	if model.DB == nil {
		return refs
	}
	var keys []string
	if err := model.DB.Model(&model.ModelAuditBlob{}).
		Where("storage_backend = ?", "local").
		Pluck("object_key", &keys).Error; err != nil {
		return refs
	}
	for _, key := range keys {
		refs[filepath.ToSlash(key)] = struct{}{}
	}
	return refs
}

// S3Config configures an S3/MinIO/OSS-compatible encrypted blob store using AWS SigV4.
type S3Config struct {
	Endpoint  string
	Region    string
	Bucket    string
	Prefix    string
	AccessKey string
	SecretKey string
	PathStyle bool
}

func loadS3ConfigFromEnv() (S3Config, bool) {
	bucket := strings.TrimSpace(os.Getenv("MODEL_AUDIT_S3_BUCKET"))
	ak := strings.TrimSpace(os.Getenv("MODEL_AUDIT_S3_ACCESS_KEY"))
	sk := strings.TrimSpace(os.Getenv("MODEL_AUDIT_S3_SECRET_KEY"))
	endpoint := strings.TrimSpace(os.Getenv("MODEL_AUDIT_S3_ENDPOINT"))
	if bucket == "" || ak == "" || sk == "" || endpoint == "" {
		return S3Config{}, false
	}
	region := strings.TrimSpace(os.Getenv("MODEL_AUDIT_S3_REGION"))
	if region == "" {
		region = "us-east-1"
	}
	prefix := strings.Trim(strings.TrimSpace(os.Getenv("MODEL_AUDIT_S3_PREFIX")), "/")
	if prefix == "" {
		prefix = "model-audit"
	}
	return S3Config{
		Endpoint:  strings.TrimRight(endpoint, "/"),
		Region:    region,
		Bucket:    bucket,
		Prefix:    prefix,
		AccessKey: ak,
		SecretKey: sk,
		PathStyle: !strings.EqualFold(strings.TrimSpace(os.Getenv("MODEL_AUDIT_S3_PATH_STYLE")), "false"),
	}, true
}

// S3Store persists AES-256-GCM encrypted artifact blobs to any S3-compatible endpoint.
type S3Store struct {
	cfg    S3Config
	signer *v4.Signer
	client *http.Client
	creds  aws.Credentials
}

func NewS3Store(cfg S3Config) *S3Store {
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	return &S3Store{
		cfg:    cfg,
		signer: v4.NewSigner(),
		client: &http.Client{Timeout: 15 * time.Second},
		creds: aws.Credentials{
			AccessKeyID:     cfg.AccessKey,
			SecretAccessKey: cfg.SecretKey,
		},
	}
}

func (s *S3Store) Backend() string { return "s3" }

func (s *S3Store) objectURL(objectKey string) (string, error) {
	base, err := url.Parse(s.cfg.Endpoint)
	if err != nil {
		return "", err
	}
	cleaned := strings.TrimLeft(objectKey, "/")
	if s.cfg.PathStyle {
		base.Path = strings.TrimRight(base.Path, "/") + "/" + s.cfg.Bucket + "/" + cleaned
	} else {
		base.Host = s.cfg.Bucket + "." + base.Host
		base.Path = strings.TrimRight(base.Path, "/") + "/" + cleaned
	}
	return base.String(), nil
}

func (s *S3Store) Put(ctx context.Context, sha256Hex string, plaintext []byte) (string, int, error) {
	return s.PutWithEncryption(ctx, sha256Hex, plaintext, true)
}

func (s *S3Store) PutWithEncryption(ctx context.Context, sha256Hex string, plaintext []byte, encrypt bool) (string, int, error) {
	if len(sha256Hex) < 4 {
		return "", 0, errors.New("invalid sha256 digest")
	}
	payload := plaintext
	ver := 0
	ext := ".raw"
	if encrypt {
		var err error
		payload, ver, err = EncryptBytes(plaintext)
		if err != nil {
			return "", 0, err
		}
		ext = ".enc"
	}
	key := strings.TrimLeft(fmt.Sprintf("%s/%s/%s/%s%s", strings.Trim(s.cfg.Prefix, "/"), sha256Hex[:2], sha256Hex[2:4], sha256Hex, ext), "/")
	targetURL, err := s.objectURL(key)
	if err != nil {
		return "", 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, targetURL, bytes.NewReader(payload))
	if err != nil {
		return "", 0, err
	}
	req.ContentLength = int64(len(payload))
	req.Header.Set("Content-Type", "application/octet-stream")
	sum := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(sum[:])
	if err := s.signer.SignHTTP(ctx, s.creds, req, payloadHash, "s3", s.cfg.Region, time.Now()); err != nil {
		return "", 0, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", 0, fmt.Errorf("s3 put failed with status %d", resp.StatusCode)
	}
	return key, ver, nil
}

func (s *S3Store) Get(ctx context.Context, objectKey string) ([]byte, error) {
	targetURL, err := s.objectURL(objectKey)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	if err := s.signer.SignHTTP(ctx, s.creds, req, emptyPayloadSHA256, "s3", s.cfg.Region, time.Now()); err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("s3 get failed with status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(objectKey, ".raw") {
		return data, nil
	}
	return DecryptBytes(data)
}

func (s *S3Store) Delete(ctx context.Context, objectKey string) error {
	targetURL, err := s.objectURL(objectKey)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, targetURL, nil)
	if err != nil {
		return err
	}
	if err := s.signer.SignHTTP(ctx, s.creds, req, emptyPayloadSHA256, "s3", s.cfg.Region, time.Now()); err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		return nil
	}
	return fmt.Errorf("s3 delete failed with status %d", resp.StatusCode)
}

func (s *S3Store) PresignGetURL(ctx context.Context, objectKey string, ttl time.Duration) (string, error) {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	targetURL, err := s.objectURL(objectKey)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", err
	}
	q := req.URL.Query()
	q.Set("X-Amz-Expires", strconv.FormatInt(int64(ttl/time.Second), 10))
	req.URL.RawQuery = q.Encode()
	signedURL, _, err := s.signer.PresignHTTP(ctx, s.creds, req, emptyPayloadSHA256, "s3", s.cfg.Region, time.Now())
	return signedURL, err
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
