package httpapi

import (
	"encoding/json"
	"fmt"
	"github.com/project-symphony-suite/identity-service/internal/config"
	"github.com/project-symphony-suite/identity-service/internal/testkeys"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOperationalEndpoints(t *testing.T) {
	for _, path := range []string{"/health", "/ready"} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
			res := httptest.NewRecorder()

			NewIdentityHandler(NewMemoryRepository(), testSigning(t)).ServeHTTP(res, req)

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
	handler := NewIdentityHandler(NewMemoryRepository(), testSigning(t))
	register := httptest.NewRecorder()
	handler.ServeHTTP(register, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/auth/register", strings.NewReader(`{"email":"user@example.com","name":"Test User","password":"a-long-test-password"}`)))
	if register.Code != http.StatusCreated {
		t.Fatalf("register status = %d, body = %s", register.Code, register.Body.String())
	}
	login := httptest.NewRecorder()
	handler.ServeHTTP(login, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/auth/login", strings.NewReader(`{"email":"USER@example.com","password":"a-long-test-password"}`)))
	if login.Code != http.StatusOK {
		t.Fatalf("login status = %d, body = %s", login.Code, login.Body.String())
	}
	var tokens map[string]any
	if err := json.Unmarshal(login.Body.Bytes(), &tokens); err != nil {
		t.Fatal(err)
	}
	profileReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/users/me", nil)
	profileReq.Header.Set("Authorization", fmt.Sprintf("Bearer %v", tokens["access_token"]))
	profile := httptest.NewRecorder()
	handler.ServeHTTP(profile, profileReq)
	if profile.Code != http.StatusOK || !strings.Contains(profile.Body.String(), "user@example.com") {
		t.Fatalf("profile status = %d, body = %s", profile.Code, profile.Body.String())
	}
}

func TestIdentityRejectsDuplicateAndUnauthenticatedProfile(t *testing.T) {
	handler := NewIdentityHandler(NewMemoryRepository(), testSigning(t))
	body := `{"email":"user@example.com","name":"Test User","password":"a-long-test-password"}`
	for i := 0; i < 2; i++ {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/auth/register", strings.NewReader(body)))
		want := http.StatusCreated
		if i == 1 {
			want = http.StatusConflict
		}
		if response.Code != want {
			t.Fatalf("register %d status = %d, want %d", i, response.Code, want)
		}
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/users/me", nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("profile status = %d, want 401", response.Code)
	}
}

func TestRefreshRotatesAndLogoutRevokesToken(t *testing.T) {
	handler := NewIdentityHandler(NewMemoryRepository(), testSigning(t))
	post := func(path, body string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(body)))
		return response
	}
	if response := post("/v1/auth/register", `{"email":"refresh@example.test","name":"Synthetic User","password":"a-long-test-password"}`); response.Code != http.StatusCreated {
		t.Fatalf("register = %d", response.Code)
	}
	login := post("/v1/auth/login", `{"email":"refresh@example.test","password":"a-long-test-password"}`)
	var tokens map[string]any
	if login.Code != http.StatusOK || json.Unmarshal(login.Body.Bytes(), &tokens) != nil {
		t.Fatalf("login = %d, %s", login.Code, login.Body.String())
	}
	oldToken := fmt.Sprint(tokens["refresh_token"])
	refresh := post("/v1/auth/refresh", fmt.Sprintf(`{"refresh_token":"%s"}`, oldToken))
	if refresh.Code != http.StatusOK {
		t.Fatalf("refresh = %d, %s", refresh.Code, refresh.Body.String())
	}
	if replay := post("/v1/auth/refresh", fmt.Sprintf(`{"refresh_token":"%s"}`, oldToken)); replay.Code != http.StatusUnauthorized {
		t.Fatalf("replay = %d, want 401", replay.Code)
	}
	if err := json.Unmarshal(refresh.Body.Bytes(), &tokens); err != nil {
		t.Fatal(err)
	}
	newToken := fmt.Sprint(tokens["refresh_token"])
	body := fmt.Sprintf(`{"refresh_token":"%s"}`, newToken)
	if logout := post("/v1/auth/logout", body); logout.Code != http.StatusNoContent {
		t.Fatalf("logout = %d, want 204", logout.Code)
	}
	if revoked := post("/v1/auth/refresh", body); revoked.Code != http.StatusUnauthorized {
		t.Fatalf("revoked refresh = %d, want 401", revoked.Code)
	}
}

func TestMetricsEndpoint(t *testing.T) {
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil)
	res := httptest.NewRecorder()

	NewIdentityHandler(NewMemoryRepository(), testSigning(t)).ServeHTTP(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusOK)
	}
	if !strings.Contains(res.Body.String(), "identity_service_up 1") {
		t.Fatalf("metrics body missing service gauge: %q", res.Body.String())
	}
}

func TestUnknownPathReturnsNotFound(t *testing.T) {
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/missing", nil)
	res := httptest.NewRecorder()

	NewIdentityHandler(NewMemoryRepository(), testSigning(t)).ServeHTTP(res, req)

	if res.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusNotFound)
	}
}

func TestUnsupportedMethodReturnsMethodNotAllowed(t *testing.T) {
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/health", nil)
	res := httptest.NewRecorder()

	NewIdentityHandler(NewMemoryRepository(), testSigning(t)).ServeHTTP(res, req)

	if res.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusMethodNotAllowed)
	}
}

func TestRequestIDIsGenerated(t *testing.T) {
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/health", nil)
	res := httptest.NewRecorder()

	NewIdentityHandler(NewMemoryRepository(), testSigning(t)).ServeHTTP(res, req)

	if got := res.Header().Get("X-Request-ID"); got == "" {
		t.Fatal("X-Request-ID header is empty")
	}
}

func TestRegistrationPolicy(t *testing.T) {
	handler := NewIdentityHandler(failedUsers{}, testSigning(t))
	// Only a valid request reaches the failing repository.
	check := func(email, name, password string, valid bool) {
		t.Helper()
		body, err := json.Marshal(map[string]string{"email": email, "name": name, "password": password})
		if err != nil {
			t.Fatal(err)
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, httptest.NewRequestWithContext(t.Context(), "POST", "/v1/auth/register", strings.NewReader(string(body))))
		want := http.StatusBadRequest
		if valid {
			want = http.StatusServiceUnavailable
		}
		if res.Code != want {
			t.Fatalf("email %q name bytes %d password bytes %d: got %d want %d", email, len(name), len(password), res.Code, want)
		}
	}
	const email = " A.b+tag@Sub-1.Example.test "
	const password = "abcdefghijkl"
	max := strings.Repeat("a", 64) + "@" + strings.Repeat("b.", 93) + "com"
	check(max, "A", password, true)
	for _, bad := range []string{"@", "a@@b", "a@b", ".a@x.test", "a..b@x.test", "a@-x.test", "a@x-.test", "a@x..test", "é@x.test", "A <a@x.test>", strings.Repeat("a", 65) + "@x.test", "a@" + strings.Repeat("x", 64) + ".test", max + "x"} {
		check(bad, "A", password, false)
	}
	check(email, "  ", password, false)
	for _, char := range []string{"a", "é", "😀"} {
		check(email, " "+strings.Repeat(char, 100)+" ", strings.Repeat(char, 12), true)
		check(email, char, strings.Repeat(char, 128), true)
		check(email, strings.Repeat(char, 101), password, false)
		check(email, char, strings.Repeat(char, 11), false)
		check(email, char, strings.Repeat(char, 129), false)
	}
}

func TestUnicodeRegistrationLogin(t *testing.T) {
	handler := NewIdentityHandler(NewMemoryRepository(), testSigning(t))
	password := strings.Repeat("😀", 128)
	for _, tc := range []struct {
		path, body string
		status     int
	}{
		{"register", `{"email":" A.B+tag@Example.test ","name":" É ","password":"` + password + `"}`, 201},
		{"login", `{"email":"a.b+tag@example.test","password":"` + password + `"}`, 200},
	} {
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, httptest.NewRequestWithContext(t.Context(), "POST", "/v1/auth/"+tc.path, strings.NewReader(tc.body)))
		if res.Code != tc.status {
			t.Fatalf("%s: %d", tc.path, res.Code)
		}
	}
}

func testSigning(t *testing.T) *config.Signing {
	return &config.Signing{ID: "test", Key: testkeys.Key(t)}
}
