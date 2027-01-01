package client

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/viovy/vigo-mcp/internal/auth"
)

const (
	cloudEventSpecVersion = "1.0"
	cloudEventContentType = "application/cloudevents+json"
	headerCloudEventSig   = "X-Vigo-Signature-256"
	headerCeSpecVersion   = "Ce-Specversion"
	headerCeType          = "Ce-Type"
	headerCeID            = "Ce-Id"
	headerCeSource        = "Ce-Source"
)

// CloudEvent is the CloudEvents v1.0 envelope shared with viovy/vigo-api and
// viovy/iazio-harness-api webhook receivers.
type CloudEvent struct {
	SpecVersion    string         `json:"specversion"`
	ID             string         `json:"id"`
	Source         string         `json:"source"`
	Type           string         `json:"type"`
	Subject        string         `json:"subject,omitempty"`
	TenantID       string         `json:"tenantid,omitempty"`
	Traceparent    string         `json:"traceparent,omitempty"`
	IdempotencyKey string         `json:"idempotencykey,omitempty"`
	Time           string         `json:"time"`
	Data           map[string]any `json:"data,omitempty"`
}

// SignCloudEventBody produces the sha256=<hex> HMAC signature header value.
func SignCloudEventBody(body, secret []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// ReportFinding signs and POSTs a ViGo CloudEvent to the configured iazio
// factory findings webhook receiver.
func (c *Client) ReportFinding(ctx context.Context, ev CloudEvent) (Response, error) {
	target := strings.TrimSpace(c.FindingsWebhookURL)
	if target == "" {
		return Response{StatusCode: http.StatusServiceUnavailable}, fmt.Errorf("%s is not configured", "VIGO_MCP_FINDINGS_WEBHOOK_URL")
	}
	secret := strings.TrimSpace(c.FindingsWebhookSecret)
	if secret == "" {
		return Response{StatusCode: http.StatusServiceUnavailable}, fmt.Errorf("%s is not configured", "VIGO_CLOUDEVENTS_HMAC_SECRET")
	}
	if ev.SpecVersion == "" {
		ev.SpecVersion = cloudEventSpecVersion
	}
	body, err := json.Marshal(ev)
	if err != nil {
		return Response{}, fmt.Errorf("marshal vigo cloudevent: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return Response{}, fmt.Errorf("build vigo findings webhook request: %w", err)
	}
	req.Header.Set(headerContentType, cloudEventContentType)
	req.Header.Set(headerCeSpecVersion, ev.SpecVersion)
	req.Header.Set(headerCeType, ev.Type)
	req.Header.Set(headerCeID, ev.ID)
	req.Header.Set(headerCeSource, ev.Source)
	if ev.Traceparent != "" {
		req.Header.Set(auth.TraceparentHeaderName, ev.Traceparent)
	}
	if ev.IdempotencyKey != "" {
		req.Header.Set(auth.IdempotencyHeaderName, ev.IdempotencyKey)
	}
	req.Header.Set(headerCloudEventSig, SignCloudEventBody(body, []byte(secret)))
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return Response{}, fmt.Errorf("vigo findings webhook request failed: %w", err)
	}
	return readVigoResponse(resp)
}
