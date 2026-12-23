package httpapi

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type failedUsers struct{ UserRepository }

func (failedUsers) Ready() error                                { return io.ErrClosedPipe }
func (failedUsers) Create(string, string, string) (User, error) { return User{}, io.ErrClosedPipe }
func (failedUsers) ByEmail(string) (User, bool, error)          { return User{}, false, io.ErrClosedPipe }
func (failedUsers) ByID(string) (User, bool, error)             { return User{}, false, io.ErrClosedPipe }
func (failedUsers) RotateRefresh(string, string, time.Time) (string, bool, error) {
	return "", false, io.ErrClosedPipe
}
func (failedUsers) RevokeRefresh(string) error { return io.ErrClosedPipe }
func TestAuthFailures(t *testing.T) {
	token := "{\"refresh_token\":\"" + strings.Repeat("x", 43) + "\"}"
	registration := "{\"email\":\"a@example.test\",\"name\":\"A\",\"password\":\"abcdefghijkl\"}"
	users := NewMemoryRepository()
	failed := failedUsers{users}
	for _, tc := range []struct {
		store      UserRepository
		path, body string
		want       int
	}{
		{users, "register", registration, 201}, {users, "register", registration, 409}, {failed, "register", registration, 503},
		{users, "register", "{} {}", 400}, {users, "login", "{", 400}, {users, "login", "{}", 401}, {failed, "login", "{}", 503},
		{users, "login", "{\"email\":\"a@example.test\",\"password\":\"wrong\"}", 401},
		{users, "refresh", "{", 400}, {users, "refresh", "{}", 401}, {failed, "refresh", token, 503},
		{users, "logout", "{", 400}, {users, "logout", "{}", 400}, {failed, "logout", token, 503},
	} {
		w := httptest.NewRecorder()
		NewIdentityHandler(tc.store, nil).ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "POST", "/v1/auth/"+tc.path, strings.NewReader(tc.body)))
		if w.Code != tc.want {
			t.Errorf("%s: got %d want %d", tc.path, w.Code, tc.want)
		}
	}
	for _, tc := range []struct {
		store UserRepository
		want  int
	}{{users, 404}, {failed, 503}} {
		a := api{users: tc.store}
		w := httptest.NewRecorder()
		a.profile(w, httptest.NewRequestWithContext(t.Context(), "GET", "/v1/users/me", nil))
		if w.Code != tc.want {
			t.Error(w.Code)
		}
	}
	for path, want := range map[string]int{"/ready": 503, "/v1/users/me": 401} {
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(t.Context(), "GET", path, nil)
		r.Header.Set("Authorization", "Bearer malformed")
		NewIdentityHandler(failed, nil).ServeHTTP(w, r)
		if w.Code != want {
			t.Error(w.Code)
		}
	}
}
