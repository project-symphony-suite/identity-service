package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/project-symphony-suite/identity-service/internal/config"
	"github.com/project-symphony-suite/identity-service/internal/httpapi"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, logger)
	stop()
	if err != nil {
		logger.Error("service stopped", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	users := httpapi.NewMemoryRepository()
	var closeRepository func()
	if cfg.IdentityDatabaseURL != "" {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		repository, err := httpapi.NewPostgresRepository(ctx, cfg.IdentityDatabaseURL)
		cancel()
		if err != nil {
			return err
		}
		users = repository
		closeRepository = repository.Close
	}
	if closeRepository != nil {
		defer closeRepository()
	}
	server := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           requestLogging(logger, httpapi.NewIdentityHandler(users, []byte(cfg.JWTSecret))),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: time.Minute,
	}
	logger.Info("listening", "addr", cfg.HTTPAddr)
	return serve(ctx, server)
}

func serve(ctx context.Context, server *http.Server) error {
	done := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() {
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		done <- server.Shutdown(shutdownCtx)
	})
	err := server.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	if !stop() {
		return errors.Join(err, <-done)
	}
	return err
}

func requestLogging(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		logger.Info("http request", "method", r.Method, "path", r.URL.Path, "duration_ms", time.Since(start).Milliseconds(), "request_id", w.Header().Get("X-Request-ID"))
	})
}
