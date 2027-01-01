package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/viovy/vigo-mcp/internal/audit"
	"github.com/viovy/vigo-mcp/internal/auth"
	"github.com/viovy/vigo-mcp/internal/client"
	"github.com/viovy/vigo-mcp/internal/config"
	mcpserver "github.com/viovy/vigo-mcp/internal/mcp"
	"github.com/viovy/vigo-mcp/internal/remoteserver"
)

var (
	version = "0.1.0-dev"
	commit  = "unknown"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if err := run(os.Args[1:]); err != nil {
		slog.Error("vigo-mcp exited with error", slog.String("error", err.Error()))
		os.Exit(1)
	}
}

func run(args []string) error {
	mode := "stdio"
	if len(args) > 0 {
		mode = strings.ToLower(strings.TrimSpace(args[0]))
	}
	switch mode {
	case "version", "--version", "-v":
		_, err := fmt.Fprintf(os.Stdout, "vigo-mcp %s (%s)\n", version, commit)
		return err
	case "serve", "http":
		return runHTTP()
	case "stdio":
		return runStdio()
	default:
		return fmt.Errorf("unknown command %q (expected serve, stdio, or version)", mode)
	}
}

func buildGateway(cfg config.Config) (*mcpserver.Gateway, func(), error) {
	if err := cfg.Validate(); err != nil {
		return nil, nil, err
	}
	var auditLogger *audit.Logger
	cleanup := func() {
		// Stderr writer is process-owned and requires no close.
	}
	if cfg.AuditLogPath != "" {
		l, err := audit.OpenFileLogger(cfg.AuditLogPath)
		if err != nil {
			return nil, nil, err
		}
		auditLogger = l
		cleanup = func() { _ = l.Close() }
	} else {
		auditLogger = audit.NewLogger(os.Stderr)
	}
	vigoClient := client.New(cfg.VigoAPIURL, nil)
	vigoClient.FindingsWebhookURL = cfg.FindingsWebhookURL
	vigoClient.FindingsWebhookSecret = cfg.FindingsWebhookSecret
	gw := &mcpserver.Gateway{
		Client:           vigoClient,
		Audit:            auditLogger,
		MaxResponseBytes: cfg.MaxResponseBytes,
		Version:          version,
		Metrics:          &mcpserver.Metrics{},
	}
	return gw, cleanup, nil
}

func runHTTP() error {
	cfg := config.LoadConfig()
	gw, cleanup, err := buildGateway(cfg)
	if err != nil {
		return err
	}
	defer cleanup()

	if cfg.HydraAdminURL == "" {
		return errors.New("HYDRA_ADMIN_URL is required in serve mode")
	}
	handler := remoteserver.NewHandler(remoteserver.Config{
		BasePath:         cfg.BasePath,
		ResourceURL:      cfg.OAuthResourceURL,
		AuthorizationURL: cfg.OAuthAuthorizationURL,
		AuthEnabled:      true,
		Introspector:     &auth.HydraIntrospector{AdminURL: cfg.HydraAdminURL},
		Gateway:          gw,
	})
	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		slog.Info("vigo-mcp Streamable HTTP server listening", slog.String("addr", cfg.HTTPAddr), slog.String("base_path", cfg.BasePath))
		if sErr := srv.ListenAndServe(); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			errCh <- sErr
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	}
}

func runStdio() error {
	fi, err := os.Stdin.Stat()
	if err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		return errors.New("refusing to start MCP stdio on an interactive terminal; use 'vigo-mcp serve' or pipe stdin from an MCP client")
	}
	cfg := config.LoadConfig()
	gw, cleanup, err := buildGateway(cfg)
	if err != nil {
		return err
	}
	defer cleanup()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ts, err := auth.NewM2MTokenSource(ctx, cfg.OAuthTokenURL, cfg.OAuthClientID, cfg.OAuthClientSecret, []string{auth.ScopeRead, auth.ScopePlan})
	if err != nil {
		return err
	}
	tok, err := ts.Token()
	if err != nil {
		return fmt.Errorf("acquire M2M token: %w", err)
	}
	gw.FallbackPrincipal = &auth.Principal{
		Subject:   cfg.OAuthClientID,
		ClientID:  cfg.OAuthClientID,
		TenantID:  strings.TrimSpace(os.Getenv("VIGO_TENANT_ID")),
		Scopes:    map[string]bool{auth.ScopeRead: true, auth.ScopePlan: true},
		RawBearer: tok.AccessToken,
	}
	return gw.NewServer().Run(ctx, &mcp.StdioTransport{})
}
