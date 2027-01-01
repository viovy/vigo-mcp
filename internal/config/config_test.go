package config

import "testing"

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{
			name: "valid https config",
			cfg: Config{
				VigoAPIURL:       "https://tian.go.ro/vigo",
				HydraAdminURL:    "http://192.168.0.10:18080/hydra-admin",
				OAuthClientID:    DefaultOAuthClientID,
				MaxResponseBytes: DefaultMaxResponseBytes,
			},
		},
		{
			name: "valid loopback http config",
			cfg: Config{
				VigoAPIURL:       "http://127.0.0.1:8080",
				OAuthClientID:    DefaultOAuthClientID,
				MaxResponseBytes: 1024,
			},
		},
		{
			name: "rejects static VIGO_API_TOKEN fallback",
			cfg: Config{
				VigoAPIURL:             "https://tian.go.ro/vigo",
				OAuthClientID:          DefaultOAuthClientID,
				MaxResponseBytes:       DefaultMaxResponseBytes,
				ProhibitedStaticAPITok: true,
			},
			wantErr: true,
		},
		{
			name: "rejects iazio-mcp client reuse",
			cfg: Config{
				VigoAPIURL:       "https://tian.go.ro/vigo",
				OAuthClientID:    "iazio-mcp-gemini",
				MaxResponseBytes: DefaultMaxResponseBytes,
			},
			wantErr: true,
		},
		{
			name: "rejects missing VIGO_API_URL",
			cfg: Config{
				OAuthClientID:    DefaultOAuthClientID,
				MaxResponseBytes: DefaultMaxResponseBytes,
			},
			wantErr: true,
		},
		{
			name: "rejects insecure remote http when disallowed",
			cfg: Config{
				VigoAPIURL:       "http://192.168.0.10:18080/vigo",
				OAuthClientID:    DefaultOAuthClientID,
				MaxResponseBytes: DefaultMaxResponseBytes,
			},
			wantErr: true,
		},
		{
			name: "allows insecure remote http when opted in",
			cfg: Config{
				VigoAPIURL:        "http://192.168.0.10:18080/vigo",
				OAuthClientID:     DefaultOAuthClientID,
				MaxResponseBytes:  DefaultMaxResponseBytes,
				AllowInsecureHTTP: true,
			},
		},
		{
			name: "rejects response budget below floor",
			cfg: Config{
				VigoAPIURL:       "https://tian.go.ro/vigo",
				OAuthClientID:    DefaultOAuthClientID,
				MaxResponseBytes: 128,
			},
			wantErr: true,
		},
		{
			name: "allows https findings webhook URL",
			cfg: Config{
				VigoAPIURL:            "https://tian.go.ro/vigo",
				OAuthClientID:         DefaultOAuthClientID,
				MaxResponseBytes:      DefaultMaxResponseBytes,
				FindingsWebhookURL:    "https://tian.go.ro/iazio/api/v1/webhooks/vigo-events",
				FindingsWebhookSecret: "secret",
			},
		},
		{
			name: "rejects insecure findings webhook URL when disallowed",
			cfg: Config{
				VigoAPIURL:         "https://tian.go.ro/vigo",
				OAuthClientID:      DefaultOAuthClientID,
				MaxResponseBytes:   DefaultMaxResponseBytes,
				FindingsWebhookURL: "http://192.168.0.10:8080/api/v1/webhooks/vigo-events",
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate() err = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}
}

func TestLoadConfigDefaultsAndOverrides(t *testing.T) {
	t.Setenv("VIGO_API_URL", "https://tian.go.ro/vigo/")
	t.Setenv("VIGO_MCP_HTTP_ADDR", "")
	t.Setenv("VIGO_MCP_BASE_PATH", "vigo-mcp/")
	t.Setenv("OAUTH_CLIENT_ID", "")
	t.Setenv("VIGO_MCP_MAX_RESPONSE_BYTES", "4096")
	t.Setenv(FindingsWebhookURLEnv, "https://tian.go.ro/iazio/api/v1/webhooks/vigo-events/")
	t.Setenv(CloudEventsSecretEnv, "shared-secret")
	t.Setenv(ProhibitedStaticAuthEnv, "")

	cfg := LoadConfig()
	if cfg.VigoAPIURL != "https://tian.go.ro/vigo" {
		t.Fatalf("unexpected VigoAPIURL: %q", cfg.VigoAPIURL)
	}
	if cfg.HTTPAddr != DefaultHTTPAddr {
		t.Fatalf("unexpected HTTPAddr: %q", cfg.HTTPAddr)
	}
	if cfg.BasePath != "/vigo-mcp" {
		t.Fatalf("unexpected BasePath: %q", cfg.BasePath)
	}
	if cfg.OAuthClientID != DefaultOAuthClientID {
		t.Fatalf("unexpected OAuthClientID: %q", cfg.OAuthClientID)
	}
	if cfg.MaxResponseBytes != 4096 {
		t.Fatalf("unexpected MaxResponseBytes: %d", cfg.MaxResponseBytes)
	}
	if cfg.FindingsWebhookURL != "https://tian.go.ro/iazio/api/v1/webhooks/vigo-events" || cfg.FindingsWebhookSecret != "shared-secret" {
		t.Fatalf("unexpected findings config: url=%q secret=%q", cfg.FindingsWebhookURL, cfg.FindingsWebhookSecret)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}

	t.Setenv(ProhibitedStaticAuthEnv, "should-be-rejected")
	if err := LoadConfig().Validate(); err == nil {
		t.Fatal("expected error when VIGO_API_TOKEN is set")
	}
}
