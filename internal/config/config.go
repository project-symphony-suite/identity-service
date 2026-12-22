package config

import (
	"fmt"
	"net"
	"os"
	"strconv"
)

// Config contains the runtime settings for the identity service.
type Config struct {
	HTTPAddr            string
	JWTSecret           string
	IdentityDatabaseURL string
}

// Load reads and validates runtime settings from the environment.
func Load() (Config, error) {
	addr := os.Getenv("HTTP_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return Config{}, fmt.Errorf("invalid HTTP_ADDR %q: %w", addr, err)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return Config{}, fmt.Errorf("invalid HTTP_ADDR %q: port must be between 1 and 65535", addr)
	}
	secret := os.Getenv("JWT_SECRET")
	if len(secret) < 32 {
		return Config{}, fmt.Errorf("JWT_SECRET must contain at least 32 characters")
	}
	return Config{HTTPAddr: addr, JWTSecret: secret, IdentityDatabaseURL: os.Getenv("IDENTITY_DATABASE_URL")}, nil
}
