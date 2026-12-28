package httpapi

import (
	"crypto/x509"
	"encoding/pem"
	"github.com/project-symphony-suite/identity-service/internal/config"
	"github.com/project-symphony-suite/identity-service/internal/testkeys"

	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestProfilePolicy(t *testing.T) {
	signing := testSigning(t)
	handler := NewIdentityHandler(NewMemoryRepository(), signing)
	now := time.Now().Unix()
	for _, tc := range []struct {
		claim string
		value any
		want  int
	}{
		{"iss", "other", 401},
		{"aud", "wrong", 401},
		{"exp", now - 1, 401},
		{"iat", now + 60, 401},
		{"iat", nil, 401},
		{"exp", nil, 401},
		{"exp", now + 901, 401},
		{"nbf", now + 100, 401},
		{"nbf", nil, 401},
		{"nbf", 1.5, 401},
		{"iat", 1.25, 401},
		{"sub", "bad", 401},
		{"role", "admin", 403},
		{"role", "driver", 404},
		{"kid", "other", 401},
	} {
		claims := jwt.MapClaims{"sub": "00000000-0000-4000-8000-000000000001", "iss": "identity-service", "aud": "symphony-api", "iat": now, "exp": now + 120, "role": "guest"}
		token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
		token.Header["kid"] = signing.ID
		if tc.claim == "kid" {
			token.Header["kid"] = tc.value
		} else {
			claims[tc.claim] = tc.value
		}
		raw, err := token.SignedString(signing.Key)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequestWithContext(t.Context(), "GET", "/v1/users/me", nil)
		req.Header.Set("Authorization", "Bearer "+raw)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Errorf("%s: got %d want %d", tc.claim, w.Code, tc.want)
		}
	}
}

func TestRotationWindow(t *testing.T) {
	testkeys.Configure(t)
	old := testkeys.Key(t)
	encoded, err := x509.MarshalPKIXPublicKey(&old.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("JWT_PREVIOUS_PUBLIC_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: encoded})))
	t.Setenv("JWT_PREVIOUS_KEY_ID", "test")
	if _, err := config.Load(); err == nil {
		t.Fatal("duplicate key id accepted")
	}
	t.Setenv("JWT_PREVIOUS_KEY_ID", "old")
	settings, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "iss": accessIssuer, "aud": accessAudience})
	token.Header["kid"] = "old"
	signed, err := token.SignedString(old)
	if err != nil {
		t.Fatal(err)
	}
	service := api{signingKey: settings.Signing}
	if _, err := verifyAccess(signed, service.verificationKey); err != nil {
		t.Fatal(err)
	}
	t.Setenv("JWT_PREVIOUS_PUBLIC_KEY", "")
	if _, err := config.Load(); err == nil {
		t.Fatal("missing previous key accepted")
	}
	t.Setenv("JWT_PREVIOUS_KEY_ID", "")
	service.signingKey.PreviousKey = nil
	if _, err := verifyAccess(signed, service.verificationKey); err == nil {
		t.Fatal("retired key accepted")
	}
}
