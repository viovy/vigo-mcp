package config

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

const (
	// DefaultHTTPAddr is the default listen address for Streamable HTTP mode.
	DefaultHTTPAddr = ":8080"
	// DefaultBasePath is the default reverse-proxy mount prefix.
	DefaultBasePath = "/vigo-mcp"
	// DefaultOAuthClientID is the dedicated Hydra M2M client ID for vigo-mcp.
	DefaultOAuthClientID = "vigo-mcp-m2m"
	// DefaultMaxResponseBytes clamps tool payloads to stay within the MCP token budget (~3k tokens).
	DefaultMaxResponseBytes = 12288
	// MinResponseBytes is the minimum safe byte floor for clamped JSON envelopes.
	MinResponseBytes = 512

	// ProhibitedStaticAuthEnv is explicitly prohibited as fallback auth for vigo-mcp.
	ProhibitedStaticAuthEnv = "VIGO_API_TOKEN"

	// FindingsWebhookURLEnv configures the signed Vigo CloudEvents webhook sink
	// (iazio-harness-api) that receives monitoring findings reported via MCP.
	FindingsWebhookURLEnv = "VIGO_MCP_FINDINGS_WEBHOOK_URL"
	// CloudEventsSecretEnv is the shared HMAC-SHA256 secret used to sign
	// outbound Vigo CloudEvents (same contract as vigo-api).
	CloudEventsSecretEnv = "VIGO_CLOUDEVENTS_HMAC_SECRET"
)

// Config holds runtime configuration for the vigo-mcp gateway.
type Config struct {
	VigoAPIURL             string
	HTTPAddr               string
	BasePath               string
	HydraAdminURL          string
	OAuthTokenURL          string
	OAuthClientID          string
	OAuthClientSecret      string
	OAuthResourceURL       string
	OAuthAuthorizationURL  string
	MaxResponseBytes       int
	AuditLogPath           string
	FindingsWebhookURL     string
	FindingsWebhookSecret  string
	AllowInsecureHTTP      bool
	ProhibitedStaticAPITok bool
}

// LoadConfig parses vigo-mcp gateway configuration from environment variables.
// Kept standalone to preserve ADR-0222 zero-Redis/zero-iazio-core dependency scope.
func LoadConfig() Config {
	maxBytes := DefaultMaxResponseBytes
	if raw := strings.TrimSpace(os.Getenv("VIGO_MCP_MAX_RESPONSE_BYTES")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			maxBytes = parsed
		}
	}
	httpAddr := strings.TrimSpace(os.Getenv("VIGO_MCP_HTTP_ADDR"))
	if httpAddr == "" {
		httpAddr = DefaultHTTPAddr
	}
	basePath := strings.TrimSpace(os.Getenv("VIGO_MCP_BASE_PATH"))
	if basePath == "" {
		basePath = DefaultBasePath
	}
	clientID := strings.TrimSpace(os.Getenv("OAUTH_CLIENT_ID"))
	if clientID == "" {
		clientID = DefaultOAuthClientID
	}
	return Config{
		VigoAPIURL:             strings.TrimRight(strings.TrimSpace(os.Getenv("VIGO_API_URL")), "/"),
		HTTPAddr:               httpAddr,
		BasePath:               "/" + strings.Trim(basePath, "/"),
		HydraAdminURL:          strings.TrimRight(strings.TrimSpace(os.Getenv("HYDRA_ADMIN_URL")), "/"),
		OAuthTokenURL:          strings.TrimSpace(os.Getenv("OAUTH_TOKEN_URL")),
		OAuthClientID:          clientID,
		OAuthClientSecret:      strings.TrimSpace(os.Getenv("OAUTH_CLIENT_SECRET")),
		OAuthResourceURL:       strings.TrimRight(strings.TrimSpace(os.Getenv("OAUTH_RESOURCE_URL")), "/"),
		OAuthAuthorizationURL:  strings.TrimRight(strings.TrimSpace(os.Getenv("OAUTH_AUTHORIZATION_SERVER_URL")), "/"),
		MaxResponseBytes:       maxBytes,
		AuditLogPath:           strings.TrimSpace(os.Getenv("VIGO_MCP_AUDIT_LOG_PATH")),
		FindingsWebhookURL:     strings.TrimRight(strings.TrimSpace(os.Getenv(FindingsWebhookURLEnv)), "/"),
		FindingsWebhookSecret:  strings.TrimSpace(os.Getenv(CloudEventsSecretEnv)),
		AllowInsecureHTTP:      strings.EqualFold(strings.TrimSpace(os.Getenv("VIGO_MCP_ALLOW_INSECURE_HTTP")), "true"),
		ProhibitedStaticAPITok: strings.TrimSpace(os.Getenv(ProhibitedStaticAuthEnv)) != "",
	}
}

// Validate enforces fail-closed auth segregation and required endpoint settings.
func (c Config) Validate() error {
	if c.ProhibitedStaticAPITok {
		return fmt.Errorf("auth segregation violation: %s must not be set for vigo-mcp; use dedicated OAuth2 client %q", ProhibitedStaticAuthEnv, DefaultOAuthClientID)
	}
	if err := validateClientID(c.OAuthClientID); err != nil {
		return err
	}
	if err := validateURL("VIGO_API_URL", c.VigoAPIURL, c.AllowInsecureHTTP); err != nil {
		return err
	}
	if c.HydraAdminURL != "" {
		if err := validateURL("HYDRA_ADMIN_URL", c.HydraAdminURL, true); err != nil {
			return err
		}
	}
	if c.FindingsWebhookURL != "" {
		if err := validateURL(FindingsWebhookURLEnv, c.FindingsWebhookURL, c.AllowInsecureHTTP); err != nil {
			return err
		}
	}
	if c.MaxResponseBytes < MinResponseBytes {
		return fmt.Errorf("VIGO_MCP_MAX_RESPONSE_BYTES must be >= %d (got %d)", MinResponseBytes, c.MaxResponseBytes)
	}
	return nil
}

func validateClientID(clientID string) error {
	trimmed := strings.ToLower(strings.TrimSpace(clientID))
	if trimmed == "" {
		return fmt.Errorf("OAUTH_CLIENT_ID is required")
	}
	if strings.HasPrefix(trimmed, "iazio-mcp") {
		return fmt.Errorf("auth segregation violation: OAUTH_CLIENT_ID %q must not reuse iazio-mcp credentials", clientID)
	}
	return nil
}

func validateURL(name, raw string, allowHTTP bool) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("%s is required", name)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%s must be a valid absolute URL: %q", name, raw)
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && allowHTTP {
		return nil
	}
	if u.Scheme == "http" && isLoopbackHost(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("%s must use https (got scheme %q)", name, u.Scheme)
}

func isLoopbackHost(host string) bool {
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}
