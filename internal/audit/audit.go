package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	// DecisionAllow marks an authorized and executed MCP tool call.
	DecisionAllow = "ALLOW"
	// DecisionDeny marks a rejected MCP tool call.
	DecisionDeny = "DENY"
)

// Record is an immutable structured audit entry emitted for every MCP tool call.
type Record struct {
	Timestamp      string `json:"timestamp"`
	CallerID       string `json:"caller_id"`
	TenantID       string `json:"tenant_id"`
	Tool           string `json:"tool"`
	Tier           int    `json:"tier"`
	ResourceID     string `json:"resource_id,omitempty"`
	JobID          string `json:"job_id,omitempty"`
	StoryID        string `json:"story_id,omitempty"`
	Traceparent    string `json:"traceparent,omitempty"`
	PlanHash       string `json:"plan_hash,omitempty"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
	Decision       string `json:"decision"`
	HTTPStatus     int    `json:"http_status,omitempty"`
	DurationMS     int64  `json:"duration_ms"`
	OriginalBytes  int    `json:"original_bytes,omitempty"`
	ReturnedBytes  int    `json:"returned_bytes,omitempty"`
	ClampedBytes   int    `json:"clamped_bytes,omitempty"`
	Truncated      bool   `json:"truncated,omitempty"`
	Error          string `json:"error,omitempty"`
}

// Logger writes append-only JSONL audit records safely from concurrent goroutines.
type Logger struct {
	mu     sync.Mutex
	writer io.Writer
	closer io.Closer
	nowFn  func() time.Time
}

// NewLogger constructs a Logger writing JSONL entries to w.
func NewLogger(w io.Writer) *Logger {
	if w == nil {
		w = io.Discard
	}
	return &Logger{
		writer: w,
		nowFn:  func() time.Time { return time.Now().UTC() },
	}
}

// OpenFileLogger opens or creates an append-only JSONL audit log file (mode 0600).
func OpenFileLogger(path string) (*Logger, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("create audit log dir: %w", err)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log file: %w", err)
	}
	l := NewLogger(f)
	l.closer = f
	return l, nil
}

// Log appends a single JSONL audit record.
func (l *Logger) Log(rec Record) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if rec.Timestamp == "" {
		rec.Timestamp = l.nowFn().Format(time.RFC3339Nano)
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal audit record: %w", err)
	}
	line = append(line, '\n')
	_, err = l.writer.Write(line)
	return err
}

// Close closes the underlying file handle if owned by the Logger.
func (l *Logger) Close() error {
	if l == nil || l.closer == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	err := l.closer.Close()
	l.closer = nil
	return err
}
