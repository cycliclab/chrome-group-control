package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/api"
	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/lease"
	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/store"
)

type startupConfig struct {
	AllowDevAuth    bool
	DatabaseURL     string
	OperatorToken   string
	TLSClientCAFile string
}

func validateStartupConfig(cfg startupConfig) error {
	if cfg.AllowDevAuth {
		return nil
	}
	if strings.TrimSpace(cfg.DatabaseURL) == "" {
		return errors.New("fail-closed: CGC_DATABASE_URL is required when CGC_ALLOW_DEV_AUTH_HEADERS is not true")
	}
	if strings.TrimSpace(cfg.OperatorToken) == "" && strings.TrimSpace(cfg.TLSClientCAFile) == "" {
		return errors.New("fail-closed: at least one auth source (CGC_OPERATOR_TOKEN or CGC_TLS_CLIENT_CA_FILE) is required when CGC_ALLOW_DEV_AUTH_HEADERS is not true")
	}
	return nil
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	addr := envOr("CGC_LISTEN_ADDR", ":8443")
	sweepIntervalSec := envIntOr("CGC_LEASE_SWEEP_INTERVAL_SEC", 5)
	artifactDir := envOr("CGC_ARTIFACT_DIR", "/var/lib/cgc/artifacts")
	publicBaseURL := strings.TrimSpace(os.Getenv("CGC_PUBLIC_BASE_URL"))
	operatorToken := strings.TrimSpace(os.Getenv("CGC_OPERATOR_TOKEN"))
	artifactSecret := []byte(strings.TrimSpace(os.Getenv("CGC_ARTIFACT_SIGNING_SECRET")))
	allowDevAuth := strings.EqualFold(strings.TrimSpace(os.Getenv("CGC_ALLOW_DEV_AUTH_HEADERS")), "true")
	dbURL := strings.TrimSpace(os.Getenv("CGC_DATABASE_URL"))
	tlsCert := strings.TrimSpace(os.Getenv("CGC_TLS_CERT_FILE"))
	tlsKey := strings.TrimSpace(os.Getenv("CGC_TLS_KEY_FILE"))
	tlsClientCA := strings.TrimSpace(os.Getenv("CGC_TLS_CLIENT_CA_FILE"))

	if err := validateStartupConfig(startupConfig{
		AllowDevAuth:    allowDevAuth,
		DatabaseURL:     dbURL,
		OperatorToken:   operatorToken,
		TLSClientCAFile: tlsClientCA,
	}); err != nil {
		logger.Error("control-plane startup configuration rejected", "error", err)
		os.Exit(1)
	}

	var st store.Store
	if dbURL != "" {
		db, err := sql.Open(envOr("CGC_DB_DRIVER", "pgx"), dbURL)
		if err != nil {
			logger.Error("failed to open PostgreSQL database", "error", err)
			os.Exit(1)
		}
		defer db.Close()
		db.SetMaxOpenConns(envIntOr("CGC_DB_MAX_OPEN_CONNS", 25))
		db.SetMaxIdleConns(envIntOr("CGC_DB_MAX_IDLE_CONNS", 10))
		db.SetConnMaxLifetime(30 * time.Minute)
		pingCtx, pingCancel := context.WithTimeout(context.Background(), 5*time.Second)
		err = db.PingContext(pingCtx)
		pingCancel()
		if err != nil {
			logger.Error("failed to ping PostgreSQL database", "error", err)
			os.Exit(1)
		}
		st = store.NewPostgresStore(db)
		logger.Info("using PostgreSQL persistent store")
	} else {
		logger.Warn("CGC_DATABASE_URL not set; using in-memory store (dev/test mode only)")
		st = store.NewMemoryStore()
	}

	sweeper := lease.NewSweeper(st, time.Duration(sweepIntervalSec)*time.Second)

	srv := api.NewServer(st, api.Config{
		OperatorToken:       operatorToken,
		ArtifactSecret:      artifactSecret,
		ArtifactDir:         artifactDir,
		PublicBaseURL:       publicBaseURL,
		AllowDevAuthHeaders: allowDevAuth,
	})

	httpServer := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	if tlsClientCA != "" {
		caPEM, err := os.ReadFile(tlsClientCA)
		if err != nil {
			logger.Error("failed to read mTLS client CA", "path", tlsClientCA, "error", err)
			os.Exit(1)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			logger.Error("failed to parse mTLS client CA PEM", "path", tlsClientCA)
			os.Exit(1)
		}
		httpServer.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS13,
			ClientCAs:  pool,
			ClientAuth: tls.VerifyClientCertIfGiven,
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go sweeper.Start(ctx)

	errCh := make(chan error, 1)
	go func() {
		logger.Info("cgc control-plane starting",
			"addr", addr,
			"tls_enabled", tlsCert != "" && tlsKey != "",
			"mtls_ca_loaded", tlsClientCA != "",
		)
		if tlsCert != "" && tlsKey != "" {
			errCh <- httpServer.ListenAndServeTLS(tlsCert, tlsKey)
			return
		}
		errCh <- httpServer.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received, draining connections")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "error", err)
			os.Exit(1)
		}
		logger.Info("cgc control-plane stopped cleanly")
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server exited with error", "error", err)
			os.Exit(1)
		}
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envIntOr(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}
