package clamp

import (
	"encoding/json"
	"unicode/utf8"
)

const (
	defaultHint = "Narrow query filters (cluster_id, limit, or PromQL selector) to fit within the MCP token budget."
	minFloor    = 512
)

// Result captures the outcome of clamping a JSON tool payload to a byte budget.
type Result struct {
	Body          []byte
	OriginalBytes int
	ReturnedBytes int
	OmittedBytes  int
	Truncated     bool
}

type clampedEnvelope struct {
	Truncated     bool   `json:"truncated"`
	OriginalBytes int    `json:"original_bytes"`
	ReturnedBytes int    `json:"returned_bytes"`
	OmittedBytes  int    `json:"omitted_bytes"`
	Hint          string `json:"hint"`
	Preview       string `json:"preview"`
}

// ClampJSON enforces a strict maximum byte budget on JSON responses.
// Oversized payloads are replaced with a valid UTF-8 JSON envelope carrying
// truncation metadata and a bounded preview slice.
func ClampJSON(raw []byte, maxBytes int) Result {
	orig := len(raw)
	if maxBytes < minFloor {
		maxBytes = minFloor
	}
	if orig <= maxBytes {
		return Result{
			Body:          raw,
			OriginalBytes: orig,
			ReturnedBytes: orig,
			OmittedBytes:  0,
			Truncated:     false,
		}
	}

	previewLimit := maxBytes / 2
	env := buildEnvelope(raw, orig, previewLimit)
	body, err := json.Marshal(env)
	for err == nil && len(body) > maxBytes && previewLimit > 0 {
		previewLimit /= 2
		env = buildEnvelope(raw, orig, previewLimit)
		body, err = json.Marshal(env)
	}
	if err != nil {
		body = []byte(`{"truncated":true,"hint":"payload omitted"}`)
	}
	return Result{
		Body:          body,
		OriginalBytes: orig,
		ReturnedBytes: len(body),
		OmittedBytes:  orig - envPreviewLen(env.Preview),
		Truncated:     true,
	}
}

func buildEnvelope(raw []byte, orig, previewLimit int) clampedEnvelope {
	preview := safeUTF8Prefix(raw, previewLimit)
	return clampedEnvelope{
		Truncated:     true,
		OriginalBytes: orig,
		ReturnedBytes: len(preview),
		OmittedBytes:  orig - len(preview),
		Hint:          defaultHint,
		Preview:       preview,
	}
}

func envPreviewLen(preview string) int {
	return len(preview)
}

func safeUTF8Prefix(raw []byte, limit int) string {
	if limit <= 0 || len(raw) == 0 {
		return ""
	}
	if limit > len(raw) {
		limit = len(raw)
	}
	slice := raw[:limit]
	for len(slice) > 0 && !utf8.Valid(slice) {
		slice = slice[:len(slice)-1]
	}
	return string(slice)
}
