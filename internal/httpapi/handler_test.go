package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOperationalEndpoints(t *testing.T) {
	for _, path := range []string{"/health", "/ready"} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			res := httptest.NewRecorder()

			NewHandler().ServeHTTP(res, req)

			if res.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d", res.Code, http.StatusOK)
			}
			var body map[string]string
			if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if body["status"] != "ok" {
				t.Fatalf("status body = %q, want %q", body["status"], "ok")
			}
		})
	}
}

func TestRegisterLoginAndReadProfile(t *testing.T) {
	handler := NewIdentityHandler(NewMemoryRepository(), []byte("test-signing-key-with-at-least-32-chars"))
	register := httptest.NewRecorder()
	handler.ServeHTTP(register, httptest.NewRequest(http.MethodPost, "/v1/auth/register", strings.NewReader(`{"email":"user@example.com","name":"Test User","password":"a-long-test-password"}`)))
	if register.Code != http.StatusCreated {
		t.Fatalf("register status = %d, body = %s", register.Code, register.Body.String())
	}
	login := httptest.NewRecorder()
	handler.ServeHTTP(login, httptest.NewRequest(http.MethodPost, "/v1/auth/login", strings.NewReader(`{"email":"USER@example.com","password":"a-long-test-password"}`)))
	if login.Code != http.StatusOK {
		t.Fatalf("login status = %d, body = %s", login.Code, login.Body.String())
	}
	var tokens map[string]any
	if err := json.Unmarshal(login.Body.Bytes(), &tokens); err != nil {
		t.Fatal(err)
	}
	profileReq := httptest.NewRequest(http.MethodGet, "/v1/users/me", nil)
	profileReq.Header.Set("Authorization", fmt.Sprintf("Bearer %v", tokens["access_token"]))
	profile := httptest.NewRecorder()
	handler.ServeHTTP(profile, profileReq)
	if profile.Code != http.StatusOK || !strings.Contains(profile.Body.String(), "user@example.com") {
		t.Fatalf("profile status = %d, body = %s", profile.Code, profile.Body.String())
	}
}

func TestIdentityRejectsDuplicateAndUnauthenticatedProfile(t *testing.T) {
	handler := NewIdentityHandler(NewMemoryRepository(), []byte("test-signing-key-with-at-least-32-chars"))
	body := `{"email":"user@example.com","name":"Test User","password":"a-long-test-password"}`
	for i := 0; i < 2; i++ {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/auth/register", strings.NewReader(body)))
		want := http.StatusCreated
		if i == 1 {
			want = http.StatusConflict
		}
		if response.Code != want {
			t.Fatalf("register %d status = %d, want %d", i, response.Code, want)
		}
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/v1/users/me", nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("profile status = %d, want 401", response.Code)
	}
}

func TestMetricsEndpoint(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	res := httptest.NewRecorder()

	NewHandler().ServeHTTP(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusOK)
	}
	if !strings.Contains(res.Body.String(), "identity_service_up 1") {
		t.Fatalf("metrics body missing service gauge: %q", res.Body.String())
	}
}

func TestUnknownPathReturnsNotFound(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/missing", nil)
	res := httptest.NewRecorder()

	NewHandler().ServeHTTP(res, req)

	if res.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusNotFound)
	}
}

func TestUnsupportedMethodReturnsMethodNotAllowed(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/health", nil)
	res := httptest.NewRecorder()

	NewHandler().ServeHTTP(res, req)

	if res.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusMethodNotAllowed)
	}
}

func TestRequestIDIsGenerated(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	res := httptest.NewRecorder()

	NewHandler().ServeHTTP(res, req)

	if got := res.Header().Get("X-Request-ID"); got == "" {
		t.Fatal("X-Request-ID header is empty")
	}
}
