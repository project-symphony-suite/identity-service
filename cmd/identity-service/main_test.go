package main

import (
	"context"
	"go.uber.org/goleak"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }
func TestStartup(t *testing.T) {
	t.Setenv("JWT_SECRET", strings.Repeat("x", 32))
	t.Setenv("HTTP_ADDR", "bad")
	if run(t.Context(), slog.Default()) == nil {
		t.Fatal("accepted invalid address")
	}
	t.Setenv("HTTP_ADDR", "127.0.0.1:8080")
	t.Setenv("IDENTITY_DATABASE_URL", "bad://%")
	if run(t.Context(), slog.Default()) == nil {
		t.Fatal("accepted invalid connection")
	}
	t.Setenv("IDENTITY_DATABASE_URL", "")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := run(ctx, slog.Default()); err != nil {
		t.Fatal(err)
	}
}
func TestStartupFailure(t *testing.T) {
	if serve(t.Context(), &http.Server{Addr: "invalid"}) == nil {
		t.Fatal("expected bind error")
	}
}
func TestRequestLogging(t *testing.T) {
	w := httptest.NewRecorder()
	requestLogging(slog.Default(), http.NotFoundHandler()).ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "GET", "/", nil))
	if w.Code != 404 {
		t.Fatal(w.Code)
	}
}
