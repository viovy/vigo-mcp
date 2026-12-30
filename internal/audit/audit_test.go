package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenFileLoggerAppendsRecords(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "nested", "audit.jsonl")
	logger, err := OpenFileLogger(logPath)
	if err != nil {
		t.Fatalf("OpenFileLogger failed: %v", err)
	}
	defer func() { _ = logger.Close() }()

	if err := logger.Log(Record{
		CallerID:     "vigo-mcp-m2m",
		TenantID:     "tenant-a",
		Tool:         "vigo_topology_get",
		Tier:         0,
		JobID:        "job-42",
		StoryID:      "STORY-VIGO-0894",
		Traceparent:  "00-abc-def-01",
		Decision:     DecisionAllow,
		ClampedBytes: 128,
		Truncated:    true,
	}); err != nil {
		t.Fatalf("Log allow failed: %v", err)
	}
	if err := logger.Log(Record{
		CallerID: "vigo-mcp-m2m",
		TenantID: "tenant-b",
		Tool:     "vigo_destroy_cluster",
		Tier:     3,
		Decision: DecisionDeny,
		Error:    "missing approval_token",
	}); err != nil {
		t.Fatalf("Log deny failed: %v", err)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSONL lines, got %d", len(lines))
	}
	var first, second Record
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("invalid JSON line 1: %v", err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatalf("invalid JSON line 2: %v", err)
	}
	if first.Decision != DecisionAllow || first.ClampedBytes != 128 || first.Timestamp == "" {
		t.Fatalf("unexpected first record: %+v", first)
	}
	if second.Decision != DecisionDeny || second.Tier != 3 {
		t.Fatalf("unexpected second record: %+v", second)
	}
}
