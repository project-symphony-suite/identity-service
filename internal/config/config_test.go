package config

import (
	"github.com/project-symphony-suite/identity-service/internal/testkeys"
	"testing"
)

func TestLoadDefaultsHTTPAddr(t *testing.T) {
	t.Setenv("HTTP_ADDR", "")
	testkeys.Configure(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.HTTPAddr != ":8080" {
		t.Fatalf("HTTPAddr = %q, want %q", cfg.HTTPAddr, ":8080")
	}
}

func TestLoadAcceptsValidHTTPAddr(t *testing.T) {
	t.Setenv("HTTP_ADDR", "127.0.0.1:9090")
	testkeys.Configure(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.HTTPAddr != "127.0.0.1:9090" {
		t.Fatalf("HTTPAddr = %q, want %q", cfg.HTTPAddr, "127.0.0.1:9090")
	}
}

func TestLoadRejectsInvalidHTTPAddr(t *testing.T) {
	for _, addr := range []string{"invalid", "127.0.0.1:abc", "127.0.0.1:70000", ":0"} {
		t.Run(addr, func(t *testing.T) {
			t.Setenv("HTTP_ADDR", addr)
			testkeys.Configure(t)
			if _, err := Load(); err == nil {
				t.Fatal("Load() error = nil, want invalid address error")
			}
		})
	}
}

func TestLoadRejectsInvalidKey(t *testing.T) {
	t.Setenv("HTTP_ADDR", ":8080")
	testkeys.Configure(t)
	t.Setenv("JWT_PRIVATE_KEY", "bad")
	if _, err := Load(); err == nil {
		t.Fatal("Load() error = nil, want invalid key error")
	}
}

func TestOperatorRoles(t *testing.T) {
	testkeys.Configure(t)
	const driver = "00000000-0000-4000-8000-000000000001"
	t.Setenv("DRIVER_USER_IDS", driver)
	signing, err := loadSigning()
	if err != nil || signing == nil || !signing.Drivers[driver] {
		t.Fatal("operator assignment missing")
	}
	t.Setenv("DRIVER_USER_IDS", "bad")
	if _, err := loadSigning(); err == nil {
		t.Fatal("invalid driver accepted")
	}
	t.Setenv("DRIVER_USER_IDS", "")
	t.Setenv("JWT_KEY_ID", "")
	if _, err := loadSigning(); err == nil {
		t.Fatal("missing kid accepted")
	}
}
