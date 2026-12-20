package httpapi

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
)

// NewHandler returns the service's basic operational endpoints.
func NewHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", statusHandler)
	mux.HandleFunc("GET /ready", statusHandler)
	mux.HandleFunc("GET /metrics", metricsHandler)
	return requestIDMiddleware(mux)
}

func statusHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func metricsHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = fmt.Fprintln(w, "# HELP identity_service_up Whether the identity service is running.")
	_, _ = fmt.Fprintln(w, "# TYPE identity_service_up gauge")
	_, _ = fmt.Fprintln(w, "identity_service_up 1")
}

func requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			http.Error(w, "request identifier unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("X-Request-ID", hex.EncodeToString(id[:]))
		next.ServeHTTP(w, r)
	})
}
