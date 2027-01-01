package client

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReportFindingSuccessAndHeaders(t *testing.T) {
	const secret = "findings-test-secret"
	var gotBody []byte
	var gotSig, gotType, gotSpec, gotID, gotSource string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		gotSig = r.Header.Get(headerCloudEventSig)
		gotType = r.Header.Get(headerContentType)
		gotSpec = r.Header.Get(headerCeSpecVersion)
		gotID = r.Header.Get(headerCeID)
		gotSource = r.Header.Get(headerCeSource)
		w.Header().Set(headerContentType, contentTypeJSON)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"ok","incident_id":"inc_1"}`))
	}))
	defer srv.Close()

	c := New("http://127.0.0.1:1", srv.Client())
	c.FindingsWebhookURL = srv.URL
	c.FindingsWebhookSecret = secret
	res, err := c.ReportFinding(context.Background(), CloudEvent{
		ID:             "ce-1",
		Source:         "urn:viovy:vigo-mcp",
		Type:           "io.viovy.vigo.finding.reported",
		Subject:        "cluster-a",
		TenantID:       "tenant-a",
		Traceparent:    "00-1234-5678-01",
		IdempotencyKey: "fp-1",
		Time:           "2027-01-01T00:00:00Z",
		Data:           map[string]any{"summary": "finding"},
	})
	if err != nil {
		t.Fatalf("ReportFinding: %v", err)
	}
	if res.StatusCode != http.StatusCreated || !strings.Contains(string(res.Body), "inc_1") {
		t.Fatalf("unexpected response: %+v", res)
	}
	if gotSig != SignCloudEventBody(gotBody, []byte(secret)) {
		t.Fatalf("signature mismatch: %q", gotSig)
	}
	if gotType != cloudEventContentType || gotSpec != "1.0" || gotID != "ce-1" || gotSource != "urn:viovy:vigo-mcp" {
		t.Fatalf("headers mismatch type=%q spec=%q id=%q source=%q", gotType, gotSpec, gotID, gotSource)
	}
	var decoded CloudEvent
	if err := json.Unmarshal(gotBody, &decoded); err != nil || decoded.SpecVersion != "1.0" || decoded.ID != "ce-1" {
		t.Fatalf("body decode mismatch: %+v err=%v", decoded, err)
	}
}

func TestReportFindingValidationAndErrors(t *testing.T) {
	c := New("http://127.0.0.1:1", nil)
	if _, err := c.ReportFinding(context.Background(), CloudEvent{ID: "ce-1"}); err == nil {
		t.Fatal("expected missing webhook URL error")
	}
	c.FindingsWebhookURL = "http://127.0.0.1:1/webhook"
	if _, err := c.ReportFinding(context.Background(), CloudEvent{ID: "ce-1"}); err == nil {
		t.Fatal("expected missing secret error")
	}
	c.FindingsWebhookSecret = "secret"

	if _, err := c.ReportFinding(context.Background(), CloudEvent{ID: "ce-1", Data: map[string]any{"bad": func() {}}}); err == nil {
		t.Fatal("expected marshal error for non-JSON data")
	}

	c.FindingsWebhookURL = "://bad-url"
	if _, err := c.ReportFinding(context.Background(), CloudEvent{ID: "ce-1"}); err == nil {
		t.Fatal("expected invalid target URL error")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(strings.Repeat("E", maxErrorBodyBytes+64)))
	}))
	defer srv.Close()
	c.FindingsWebhookURL = srv.URL
	var apiErr *VigoStatusError
	if _, err := c.ReportFinding(context.Background(), CloudEvent{ID: "ce-1"}); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected VigoStatusError 400, got %v", err)
	}

	closed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closed.Close()
	c.FindingsWebhookURL = closed.URL
	if _, err := c.ReportFinding(context.Background(), CloudEvent{ID: "ce-1"}); err == nil {
		t.Fatal("expected HTTP transport error")
	}
}
