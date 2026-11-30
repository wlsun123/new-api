package modelaudit

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/relay/requestplugin"
	"github.com/QuantumNous/new-api/service"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
	"gorm.io/gorm/clause"
)

const (
	defaultArtifactTTLDays = 30
	maxCapturedURLPerReq   = 4
	// A single request may contain dozens of inline images; capturing all of
	// them would multiply storage and document-extraction cost without adding
	// forensic value. Bound both the item count and JSON recursion depth.
	maxCapturedItemsPerReq = 16
	maxCaptureWalkDepth    = 32
)

type extractedMediaItem struct {
	Path          string
	MediaType     string
	MimeType      string
	Filename      string
	Data          []byte
	ExternalURL   string
	ExtractedText string
}

// CaptureRequestArtifacts captures multimodal artifacts from either multipart/form-data
// or JSON bodies (inline base64, data URIs, and SSRF-safe external URL snapshots),
// extracts PDF/DOCX text, deduplicates blobs by SHA-256, and rewrites inline payloads
// to "artifact://<artifact_id>".
func CaptureRequestArtifacts(
	ctx context.Context,
	store ArtifactStore,
	eventID string,
	requestID string,
	direction string,
	contentType string,
	body []byte,
	maxAttachmentMB int,
	ttlDays int,
) ([]byte, []model.ModelAuditArtifact) {
	if strings.Contains(strings.ToLower(contentType), "multipart/form-data") {
		return CaptureMultipartArtifacts(ctx, store, eventID, requestID, direction, contentType, body, maxAttachmentMB, ttlDays)
	}
	return CaptureBodyArtifacts(ctx, store, eventID, requestID, direction, body, maxAttachmentMB, ttlDays)
}

// CaptureMultipartArtifacts extracts uploaded files from multipart/form-data requests.
func CaptureMultipartArtifacts(
	ctx context.Context,
	store ArtifactStore,
	eventID string,
	requestID string,
	direction string,
	contentType string,
	body []byte,
	maxAttachmentMB int,
	ttlDays int,
) ([]byte, []model.ModelAuditArtifact) {
	if len(body) == 0 || model.DB == nil {
		return body, nil
	}
	maxBytes := resolveMaxAttachmentBytes(maxAttachmentMB)
	fields, files, err := requestplugin.ParseMultipartSummary(contentType, body, maxBytes)
	if err != nil {
		return body, nil
	}
	var items []extractedMediaItem
	for _, f := range files {
		if len(f.Data) == 0 {
			continue
		}
		items = append(items, extractedMediaItem{
			MediaType: classifyMediaType(f.MimeType, f.Filename),
			MimeType:  f.MimeType,
			Filename:  f.Filename,
			Data:      f.Data,
		})
	}
	_, artifacts := persistCapturedItems(ctx, store, eventID, requestID, direction, nil, items, maxBytes, ttlDays)
	if len(fields) > 0 || len(artifacts) > 0 {
		fieldMap := make(map[string]string, len(fields))
		for _, f := range fields {
			fieldMap[f.Name] = f.Value
		}
		artIDs := make([]string, 0, len(artifacts))
		for _, a := range artifacts {
			artIDs = append(artIDs, "artifact://"+a.ArtifactId)
		}
		if summaryBytes, mErr := common.Marshal(map[string]any{
			"multipart_fields": fieldMap,
			"artifacts":        artIDs,
		}); mErr == nil {
			return summaryBytes, artifacts
		}
	}
	return body, artifacts
}

// CaptureBodyArtifacts extracts inline Base64 multimodal payloads and optional SSRF-guarded
// external media URLs from a JSON body, stores deduplicated encrypted blobs via store,
// records ModelAuditBlob / ModelAuditArtifact rows, and replaces inline Base64 strings
// with "artifact://<artifact_id>" references.
func CaptureBodyArtifacts(
	ctx context.Context,
	store ArtifactStore,
	eventID string,
	requestID string,
	direction string,
	body []byte,
	maxAttachmentMB int,
	ttlDays int,
) ([]byte, []model.ModelAuditArtifact) {
	if len(body) == 0 || !gjson.ValidBytes(body) || model.DB == nil {
		return body, nil
	}
	maxBytes := resolveMaxAttachmentBytes(maxAttachmentMB)
	var items []extractedMediaItem
	var urlCount int
	walkJSONMedia(gjson.ParseBytes(body), "", "", &items, &urlCount, maxBytes, ctx, 0)
	if len(items) == 0 {
		return body, nil
	}
	return persistCapturedItems(ctx, store, eventID, requestID, direction, body, items, maxBytes, ttlDays)
}

func resolveMaxAttachmentBytes(maxAttachmentMB int) int64 {
	maxBytes := int64(maxAttachmentMB) << 20
	if maxBytes <= 0 {
		maxBytes = 20 << 20
	}
	return maxBytes
}

func persistCapturedItems(
	ctx context.Context,
	store ArtifactStore,
	eventID string,
	requestID string,
	direction string,
	patched []byte,
	items []extractedMediaItem,
	maxBytes int64,
	ttlDays int,
) ([]byte, []model.ModelAuditArtifact) {
	if len(items) == 0 || model.DB == nil {
		return patched, nil
	}
	if store == nil {
		store = GetArtifactStore()
	}
	settings := model.GetModelAuditSettings()
	if ttlDays <= 0 {
		ttlDays = settings.ArtifactTTLDays
		if ttlDays <= 0 {
			ttlDays = defaultArtifactTTLDays
		}
	}
	encrypt := settings.EncryptStoredData
	now := time.Now().Unix()
	expiresAt := now + int64(ttlDays)*86400
	var created []model.ModelAuditArtifact

	for _, item := range items {
		if int64(len(item.Data)) == 0 || int64(len(item.Data)) > maxBytes {
			continue
		}
		sum := sha256.Sum256(item.Data)
		shaHex := hex.EncodeToString(sum[:])

		var (
			objectKey string
			keyVer    int
			err       error
		)
		if ps, ok := store.(PlaintextAwareStore); ok {
			objectKey, keyVer, err = ps.PutWithEncryption(ctx, shaHex, item.Data, encrypt)
		} else {
			objectKey, keyVer, err = store.Put(ctx, shaHex, item.Data)
		}
		if err != nil {
			continue
		}

		blob := model.ModelAuditBlob{
			Sha256:         shaHex,
			MimeType:       item.MimeType,
			SizeBytes:      int64(len(item.Data)),
			StorageBackend: store.Backend(),
			ObjectKey:      objectKey,
			Encrypted:      encrypt || !strings.HasSuffix(objectKey, ".raw"),
			KeyVersion:     keyVer,
			MaxExpiresAt:   expiresAt,
			CreatedAt:      now,
		}
		if err := model.DB.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "sha256"}},
			DoUpdates: clause.Assignments(map[string]any{"max_expires_at": expiresAt}),
		}).Create(&blob).Error; err != nil {
			continue
		}

		extracted := item.ExtractedText
		if extracted == "" {
			extracted = requestplugin.ExtractDocumentText(ctx, item.MimeType, item.Filename, item.Data, 4096)
		}

		artID := "art_" + common.GetUUID()
		art := model.ModelAuditArtifact{
			ArtifactId:    artID,
			EventId:       eventID,
			RequestId:     requestID,
			Direction:     direction,
			MediaType:     item.MediaType,
			MimeType:      item.MimeType,
			Filename:      item.Filename,
			SizeBytes:     int64(len(item.Data)),
			Sha256:        shaHex,
			ExtractedText: MaskSensitiveText(extracted),
			IsSensitive:   extracted != "",
			ExpiresAt:     expiresAt,
			CreatedAt:     now,
		}
		if err := model.DB.Create(&art).Error; err != nil {
			continue
		}
		created = append(created, art)

		if len(patched) > 0 && item.Path != "" && item.ExternalURL == "" {
			if next, err := sjson.SetBytes(patched, item.Path, "artifact://"+artID); err == nil {
				patched = next
			}
		}
	}
	return patched, created
}

func walkJSONMedia(val gjson.Result, jsonPath, key string, items *[]extractedMediaItem, urlCount *int, maxBytes int64, ctx context.Context, depth int) {
	if depth > maxCaptureWalkDepth || len(*items) >= maxCapturedItemsPerReq {
		return
	}
	switch {
	case val.IsObject():
		if val.Get("type").Str == "base64" && val.Get("data").Type == gjson.String {
			if decoded, err := decodeBase64Payload(val.Get("data").Str); err == nil && len(decoded) > 0 {
				mime := val.Get("media_type").Str
				addCapturedItem(items, extractedMediaItem{
					Path:      joinGjsonPath(jsonPath, "data"),
					MediaType: classifyMediaType(mime, ""),
					MimeType:  mime,
					Data:      decoded,
				})
				return
			}
		}
		if (key == "inlineData" || key == "inline_data") && val.Get("data").Type == gjson.String {
			if decoded, err := decodeBase64Payload(val.Get("data").Str); err == nil && len(decoded) > 0 {
				mime := val.Get("mimeType").Str
				if mime == "" {
					mime = val.Get("mime_type").Str
				}
				addCapturedItem(items, extractedMediaItem{
					Path:      joinGjsonPath(jsonPath, "data"),
					MediaType: classifyMediaType(mime, ""),
					MimeType:  mime,
					Data:      decoded,
				})
				return
			}
		}
		if key == "input_audio" && val.Get("data").Type == gjson.String {
			if decoded, err := decodeBase64Payload(val.Get("data").Str); err == nil && len(decoded) > 0 {
				format := val.Get("format").Str
				mime := "audio/" + strings.TrimPrefix(format, "audio/")
				if format == "" {
					mime = "audio/mpeg"
				}
				addCapturedItem(items, extractedMediaItem{
					Path:      joinGjsonPath(jsonPath, "data"),
					MediaType: "audio",
					MimeType:  mime,
					Data:      decoded,
				})
				return
			}
		}
		filename := val.Get("filename").Str
		val.ForEach(func(k, v gjson.Result) bool {
			if len(*items) >= maxCapturedItemsPerReq {
				return false
			}
			nextPath := joinGjsonPath(jsonPath, k.Str)
			if v.Type == gjson.String {
				if strings.HasPrefix(v.Str, "data:") {
					if mime, decoded, ok := parseDataURI(v.Str); ok {
						addCapturedItem(items, extractedMediaItem{
							Path:      nextPath,
							MediaType: classifyMediaType(mime, filename),
							MimeType:  mime,
							Filename:  filename,
							Data:      decoded,
						})
						return true
					}
				}
				if (k.Str == "url" || k.Str == "file_url") && (strings.HasPrefix(v.Str, "http://") || strings.HasPrefix(v.Str, "https://")) && *urlCount < maxCapturedURLPerReq {
					*urlCount++
					if snap, ok := fetchRemoteSnapshot(ctx, v.Str, filename, maxBytes); ok {
						snap.Path = nextPath
						addCapturedItem(items, snap)
						return true
					}
				}
			}
			walkJSONMedia(v, nextPath, k.Str, items, urlCount, maxBytes, ctx, depth+1)
			return true
		})
	case val.IsArray():
		idx := 0
		val.ForEach(func(_, v gjson.Result) bool {
			if len(*items) >= maxCapturedItemsPerReq {
				return false
			}
			walkJSONMedia(v, fmt.Sprintf("%s.%d", strings.TrimPrefix(jsonPath, "."), idx), "", items, urlCount, maxBytes, ctx, depth+1)
			idx++
			return true
		})
	}
}

func addCapturedItem(items *[]extractedMediaItem, item extractedMediaItem) {
	if len(*items) >= maxCapturedItemsPerReq {
		return
	}
	*items = append(*items, item)
}

func fetchRemoteSnapshot(ctx context.Context, rawURL, filename string, maxBytes int64) (extractedMediaItem, bool) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := service.ValidateSSRFProtectedFetchURL(rawURL); err != nil {
		return extractedMediaItem{}, false
	}
	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return extractedMediaItem{}, false
	}
	resp, err := service.GetSSRFProtectedHTTPClient().Do(req)
	if err != nil {
		return extractedMediaItem{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return extractedMediaItem{}, false
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil || len(data) == 0 || int64(len(data)) > maxBytes {
		return extractedMediaItem{}, false
	}
	mimeType, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	mimeType = strings.TrimSpace(mimeType)
	if filename == "" {
		if parsed, parseErr := url.Parse(rawURL); parseErr == nil {
			base := path.Base(parsed.Path)
			if base != "" && base != "/" && base != "." {
				filename = base
			}
		}
	}
	return extractedMediaItem{
		MediaType:   classifyMediaType(mimeType, filename),
		MimeType:    mimeType,
		Filename:    filename,
		Data:        data,
		ExternalURL: rawURL,
	}, true
}

func joinGjsonPath(base, key string) string {
	// sjson/gjson escape the path separators and wildcards with a backslash.
	escaped := gjsonPathEscaper.Replace(key)
	if base == "" {
		return escaped
	}
	return base + "." + escaped
}

var gjsonPathEscaper = strings.NewReplacer(
	"\\", "\\\\",
	".", "\\.",
	"*", "\\*",
	"?", "\\?",
)

func parseDataURI(raw string) (string, []byte, bool) {
	rest, ok := strings.CutPrefix(raw, "data:")
	if !ok {
		return "", nil, false
	}
	meta, payload, ok := strings.Cut(rest, ",")
	if !ok || !strings.Contains(meta, ";base64") {
		return "", nil, false
	}
	mime, _, _ := strings.Cut(meta, ";")
	decoded, err := decodeBase64Payload(payload)
	if err != nil || len(decoded) == 0 {
		return "", nil, false
	}
	return mime, decoded, true
}

func decodeBase64Payload(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if b, err := base64.StdEncoding.DecodeString(raw); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(raw)
}

func classifyMediaType(mime, filename string) string {
	lower := strings.ToLower(mime)
	switch {
	case strings.HasPrefix(lower, "image/"):
		return "image"
	case strings.HasPrefix(lower, "audio/"):
		return "audio"
	case strings.HasPrefix(lower, "video/"):
		return "video"
	default:
		ext := strings.ToLower(path.Ext(filename))
		switch ext {
		case ".mp4", ".webm", ".mov", ".mkv":
			return "video"
		case ".mp3", ".wav", ".ogg", ".flac", ".m4a":
			return "audio"
		case ".png", ".jpg", ".jpeg", ".gif", ".webp":
			return "image"
		default:
			return "file"
		}
	}
}
