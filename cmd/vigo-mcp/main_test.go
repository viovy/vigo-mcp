package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/viovy/vigo-mcp/internal/config"
)

func TestRunVersionAndUnknown(t *testing.T) {
	if err := run([]string{"version"}); err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if err := run([]string{"--version"}); err != nil {
		t.Fatalf("--version failed: %v", err)
	}
	err := run([]string{"invalid-cmd"})
	if err == nil || !strings.Contains(err.Error(), "unknown command") {
		t.Fatalf("expected unknown command error, got %v", err)
	}
}

func TestBuildGatewayAndMissingHydra(t *testing.T) {
	badCfg := config.Config{OAuthClientID: "iazio-mcp-gemini", VigoAPIURL: "https://tian.go.ro/vigo", MaxResponseBytes: 1024}
	if _, _, err := buildGateway(badCfg); err == nil {
		t.Fatal("expected buildGateway validation error")
	}

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	validCfg := config.Config{
		VigoAPIURL:       "https://tian.go.ro/vigo",
		OAuthClientID:    config.DefaultOAuthClientID,
		MaxResponseBytes: 1024,
		AuditLogPath:     auditPath,
	}
	gw, cleanup, err := buildGateway(validCfg)
	if err != nil || gw == nil {
		t.Fatalf("buildGateway failed: %v", err)
	}
	cleanup()

	// buildGateway without AuditLogPath writes to stderr.
	validCfg.AuditLogPath = ""
	gw2, cleanup2, err := buildGateway(validCfg)
	if err != nil || gw2 == nil {
		t.Fatalf("buildGateway stderr failed: %v", err)
	}
	cleanup2()

	t.Setenv("VIGO_API_URL", "https://tian.go.ro/vigo")
	t.Setenv("HYDRA_ADMIN_URL", "")
	t.Setenv(config.ProhibitedStaticAuthEnv, "")
	t.Setenv("OAUTH_CLIENT_ID", config.DefaultOAuthClientID)
	if err := runHTTP(); err == nil || !strings.Contains(err.Error(), "HYDRA_ADMIN_URL") {
		t.Fatalf("expected missing HYDRA_ADMIN_URL error, got %v", err)
	}
}
