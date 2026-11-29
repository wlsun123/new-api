package modelaudit

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
	"gorm.io/gorm/clause"
)

const defaultArtifactTTLDays = 30

type extractedMediaItem struct {
	Path      string
	MediaType string
	MimeType  string
	Filename  string
	Data      []byte
}

// CaptureBodyArtifacts extracts inline Base64 multimodal payloads from a JSON body,
// stores deduplicated encrypted blobs via store, records ModelAuditBlob / ModelAuditArtifact
// rows, and replaces inline Base64 strings with "artifact://<artifact_id>" references.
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
	if store == nil {
		store = GetArtifactStore()
	}
	if ttlDays <= 0 {
		ttlDays = defaultArtifactTTLDays
	}
	maxBytes := int64(maxAttachmentMB) << 20
	if maxBytes <= 0 {
		maxBytes = 20 << 20
	}

	var items []extractedMediaItem
	walkJSONMedia(gjson.ParseBytes(body), "", "", &items)
	if len(items) == 0 {
		return body, nil
	}

	now := time.Now().Unix()
	expiresAt := now + int64(ttlDays)*86400
	patched := body
	var created []model.ModelAuditArtifact

	for _, item := range items {
		if int64(len(item.Data)) > maxBytes {
			continue
		}
		sum := sha256.Sum256(item.Data)
		shaHex := hex.EncodeToString(sum[:])

		objectKey, keyVer, err := store.Put(ctx, shaHex, item.Data)
		if err != nil {
			continue
		}

		blob := model.ModelAuditBlob{
			Sha256:         shaHex,
			MimeType:       item.MimeType,
			SizeBytes:      int64(len(item.Data)),
			StorageBackend: store.Backend(),
			ObjectKey:      objectKey,
			Encrypted:      true,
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

		artID := "art_" + common.GetUUID()
		art := model.ModelAuditArtifact{
			ArtifactId: artID,
			EventId:    eventID,
			RequestId:  requestID,
			Direction:  direction,
			MediaType:  item.MediaType,
			MimeType:   item.MimeType,
			Filename:   item.Filename,
			SizeBytes:  int64(len(item.Data)),
			Sha256:     shaHex,
			ExpiresAt:  expiresAt,
			CreatedAt:  now,
		}
		if err := model.DB.Create(&art).Error; err != nil {
			continue
		}
		created = append(created, art)

		if item.Path != "" {
			if next, err := sjson.SetBytes(patched, item.Path, "artifact://"+artID); err == nil {
				patched = next
			}
		}
	}
	return patched, created
}

func walkJSONMedia(val gjson.Result, path, key string, items *[]extractedMediaItem) {
	switch {
	case val.IsObject():
		if val.Get("type").Str == "base64" && val.Get("data").Type == gjson.String {
			if decoded, err := decodeBase64Payload(val.Get("data").Str); err == nil && len(decoded) > 0 {
				mime := val.Get("media_type").Str
				*items = append(*items, extractedMediaItem{
					Path:      joinGjsonPath(path, "data"),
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
				*items = append(*items, extractedMediaItem{
					Path:      joinGjsonPath(path, "data"),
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
				*items = append(*items, extractedMediaItem{
					Path:      joinGjsonPath(path, "data"),
					MediaType: "audio",
					MimeType:  mime,
					Data:      decoded,
				})
				return
			}
		}
		filename := val.Get("filename").Str
		val.ForEach(func(k, v gjson.Result) bool {
			nextPath := joinGjsonPath(path, k.Str)
			if v.Type == gjson.String && strings.HasPrefix(v.Str, "data:") {
				if mime, decoded, ok := parseDataURI(v.Str); ok {
					*items = append(*items, extractedMediaItem{
						Path:      nextPath,
						MediaType: classifyMediaType(mime, filename),
						MimeType:  mime,
						Filename:  filename,
						Data:      decoded,
					})
					return true
				}
			}
			walkJSONMedia(v, nextPath, k.Str, items)
			return true
		})
	case val.IsArray():
		idx := 0
		val.ForEach(func(_, v gjson.Result) bool {
			walkJSONMedia(v, fmt.Sprintf("%s.%d", strings.TrimPrefix(path, "."), idx), "", items)
			idx++
			return true
		})
	}
}

func joinGjsonPath(base, key string) string {
	escaped := strings.NewReplacer(".", "\\.").Replace(key)
	if base == "" {
		return escaped
	}
	return base + "." + escaped
}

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
		if strings.HasSuffix(strings.ToLower(filename), ".mp4") {
			return "video"
		}
		return "file"
	}
}
