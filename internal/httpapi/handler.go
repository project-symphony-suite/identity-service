package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"github.com/project-symphony-suite/identity-service/internal/config"
	"golang.org/x/crypto/argon2"
)

const maxBodyBytes = 8 << 10

var errEmailExists = errors.New("email exists")

type User struct {
	ID           string `json:"id"`
	Email        string `json:"email"`
	Name         string `json:"name"`
	passwordHash []byte
	passwordSalt []byte
}

// UserRepository is the persistence boundary. Phase 3 uses the in-memory adapter;
// the PostgreSQL adapter is added with the Phase 4 schema and migration conventions.
type UserRepository interface {
	Create(email, name, password string) (User, error)
	ByEmail(email string) (User, bool, error)
	ByID(id string) (User, bool, error)
	Ready() error
	IssueRefresh(userID, tokenHash string, expires time.Time) error
	RotateRefresh(oldHash, newHash string, expires time.Time) (string, bool, error)
	RevokeRefresh(tokenHash string) error
}

type refreshToken struct {
	userID  string
	expires time.Time
	revoked bool
}

type memoryUsers struct {
	mu      sync.RWMutex
	byEmail map[string]User
	byID    map[string]User
	refresh map[string]refreshToken
}

func newMemoryUsers() *memoryUsers {
	return &memoryUsers{byEmail: map[string]User{}, byID: map[string]User{}, refresh: map[string]refreshToken{}}
}

// NewMemoryRepository returns the Phase 3 development adapter.
func NewMemoryRepository() UserRepository { return newMemoryUsers() }
func (s *memoryUsers) Create(email, name, password string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.byEmail[email]; ok {
		return User{}, errEmailExists
	}
	var id [16]byte
	var salt [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return User{}, err
	}
	if _, err := rand.Read(salt[:]); err != nil {
		return User{}, err
	}
	u := User{ID: fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:]), Email: email, Name: name, passwordSalt: salt[:]}
	u.passwordHash = argon2.IDKey([]byte(password), salt[:], 1, 64*1024, 4, 32)
	s.byEmail[email], s.byID[u.ID] = u, u
	return u, nil
}
func (s *memoryUsers) ByEmail(email string) (User, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.byEmail[email]
	return u, ok, nil
}
func (s *memoryUsers) ByID(id string) (User, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.byID[id]
	return u, ok, nil
}
func (s *memoryUsers) Ready() error { return nil }
func (s *memoryUsers) IssueRefresh(userID, tokenHash string, expires time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh[tokenHash] = refreshToken{userID: userID, expires: expires}
	return nil
}
func (s *memoryUsers) RotateRefresh(oldHash, newHash string, expires time.Time) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	token, ok := s.refresh[oldHash]
	if !ok || token.revoked || !token.expires.After(time.Now()) {
		return "", false, nil
	}
	token.revoked = true
	s.refresh[oldHash] = token
	s.refresh[newHash] = refreshToken{userID: token.userID, expires: expires}
	return token.userID, true, nil
}
func (s *memoryUsers) RevokeRefresh(tokenHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if token, ok := s.refresh[tokenHash]; ok {
		token.revoked = true
		s.refresh[tokenHash] = token
	}
	return nil
}

type api struct {
	users      UserRepository
	signingKey *config.Signing
}
type userContextKey struct{}

func contextWithUser(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, userContextKey{}, id)
}
func userID(r *http.Request) string {
	id, ok := r.Context().Value(userContextKey{}).(string)
	if !ok {
		return ""
	}
	return id
}

// NewIdentityHandler wires the identity use cases to a user repository and JWT key.
func NewIdentityHandler(users UserRepository, signingKey *config.Signing) http.Handler {
	a := &api{users: users, signingKey: signingKey}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", statusHandler)
	mux.HandleFunc("GET /ready", a.ready)
	mux.HandleFunc("GET /metrics", metricsHandler)
	mux.HandleFunc("POST /v1/auth/register", a.register)
	mux.HandleFunc("POST /v1/auth/login", a.login)
	mux.HandleFunc("POST /v1/auth/refresh", a.refresh)
	mux.HandleFunc("POST /v1/auth/logout", a.logout)
	mux.Handle("GET /v1/users/me", a.authenticate(http.HandlerFunc(a.profile)))
	return requestIDMiddleware(mux)
}

var mailbox = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+/=?^_{|}~`-]+([.][A-Za-z0-9!#$%&'*+/=?^_{|}~`-]+)*@[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?([.][A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")

func validMailbox(email string) bool {
	local, _, _ := strings.Cut(email, "@")
	return len(email) <= 254 && len(local) <= 64 && mailbox.MatchString(email)
}

func (a *api) register(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    string `json:"email"`
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if !decode(w, r, &in) {
		return
	}
	in.Email = strings.TrimSpace(in.Email)
	in.Name = strings.TrimSpace(in.Name)
	passwordLength := utf8.RuneCountInString(in.Password)
	if !validMailbox(in.Email) || in.Name == "" || utf8.RuneCountInString(in.Name) > 100 || passwordLength < 12 || passwordLength > 128 {
		writeError(w, http.StatusBadRequest, "invalid registration fields")
		return
	}
	u, err := a.users.Create(strings.ToLower(in.Email), in.Name, in.Password)
	if err != nil {
		if errors.Is(err, errEmailExists) {
			writeError(w, http.StatusConflict, "email already registered")
		} else {
			writeError(w, http.StatusServiceUnavailable, "identity store unavailable")
		}
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": u.ID, "email": u.Email, "name": u.Name})
}

func (a *api) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !decode(w, r, &in) {
		return
	}
	u, ok, err := a.users.ByEmail(strings.ToLower(strings.TrimSpace(in.Email)))
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "identity store unavailable")
		return
	}
	if !ok || utf8.RuneCountInString(in.Password) > 128 {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	got := argon2.IDKey([]byte(in.Password), u.passwordSalt, 1, 64*1024, 4, 32)
	if subtle.ConstantTimeCompare(got, u.passwordHash) != 1 {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	refresh, hash, err := newRefreshToken()
	if err == nil {
		err = a.users.IssueRefresh(u.ID, hash, time.Now().Add(30*24*time.Hour))
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "identity store unavailable")
		return
	}
	a.writeTokens(w, u.ID, refresh)
}

func newRefreshToken() (string, string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	return token, hashRefreshToken(token), nil
}

func hashRefreshToken(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

func (a *api) writeTokens(w http.ResponseWriter, userID, refresh string) {
	now := time.Now()
	role := "guest"
	if a.signingKey.Drivers[userID] {
		role = "driver"
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"sub": userID, "role": role, "iat": now.Unix(), "exp": now.Add(15 * time.Minute).Unix(),
		"iss": "identity-service", "aud": "symphony-api",
	})
	token.Header["kid"] = a.signingKey.ID
	signed, err := token.SignedString(a.signingKey.Key)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to issue token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access_token": signed, "refresh_token": refresh, "token_type": "Bearer", "expires_in": 900})
}

func (a *api) refresh(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RefreshToken string `json:"refresh_token"`
	}
	if !decode(w, r, &in) {
		return
	}
	if len(in.RefreshToken) != 43 {
		writeError(w, http.StatusUnauthorized, "invalid refresh token")
		return
	}
	token, hash, err := newRefreshToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to issue token")
		return
	}
	userID, valid, err := a.users.RotateRefresh(hashRefreshToken(in.RefreshToken), hash, time.Now().Add(30*24*time.Hour))
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "identity store unavailable")
		return
	}
	if !valid {
		writeError(w, http.StatusUnauthorized, "invalid refresh token")
		return
	}
	a.writeTokens(w, userID, token)
}

func (a *api) logout(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RefreshToken string `json:"refresh_token"`
	}
	if !decode(w, r, &in) {
		return
	}
	if len(in.RefreshToken) != 43 {
		writeError(w, http.StatusBadRequest, "invalid refresh token")
		return
	}
	if err := a.users.RevokeRefresh(hashRefreshToken(in.RefreshToken)); err != nil {
		writeError(w, http.StatusServiceUnavailable, "identity store unavailable")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !bearer || len(r.Header.Values("Authorization")) != 1 || header == "" {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		claims := jwt.MapClaims{}
		token, err := jwt.ParseWithClaims(header, claims, func(t *jwt.Token) (any, error) {
			if t.Header["kid"] != a.signingKey.ID {
				return nil, errors.New("unknown signing key")
			}
			return &a.signingKey.Key.PublicKey, nil
		}, jwt.WithValidMethods([]string{"ES256"}), jwt.WithIssuer("identity-service"), jwt.WithAudience("symphony-api"), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
		sub, hasSubject := claims["sub"].(string)
		issued, hasIssue := claims["iat"].(float64)
		expires, hasExpiry := claims["exp"].(float64)
		if err != nil || token == nil || !token.Valid || !hasSubject || !config.Subject.MatchString(sub) || claims["aud"] != "symphony-api" || !hasIssue || !hasExpiry || issued != math.Trunc(issued) || expires != math.Trunc(expires) || expires <= issued || expires-issued > 900 {
			writeError(w, http.StatusUnauthorized, "invalid token")
			return
		}
		if claims["role"] != "guest" && claims["role"] != "driver" {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		next.ServeHTTP(w, r.WithContext(contextWithUser(r.Context(), sub)))
	})
}

func (a *api) profile(w http.ResponseWriter, r *http.Request) {
	u, ok, err := a.users.ByID(userID(r))
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "identity store unavailable")
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": u.ID, "email": u.Email, "name": u.Name})
}

func (a *api) ready(w http.ResponseWriter, _ *http.Request) {
	if err := a.users.Ready(); err != nil {
		writeError(w, http.StatusServiceUnavailable, "identity store unavailable")
		return
	}
	statusHandler(w, nil)
}

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		writeError(w, http.StatusBadRequest, "request body must contain one JSON object")
		return false
	}
	return true
}
func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		slog.Error("write response", "error", err)
		return
	}
}
func statusHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write([]byte(`{"status":"ok"}`)); err != nil {
		slog.Error("write response", "error", err)
		return
	}
}
func metricsHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if _, err := fmt.Fprintln(w, "# HELP identity_service_up Whether the identity service is running."); err != nil {
		slog.Error("write response", "error", err)
		return
	}
	if _, err := fmt.Fprintln(w, "# TYPE identity_service_up gauge"); err != nil {
		slog.Error("write response", "error", err)
		return
	}
	if _, err := fmt.Fprintln(w, "identity_service_up 1"); err != nil {
		slog.Error("write response", "error", err)
		return
	}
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
