package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"os"
	"regexp"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

type Signing struct {
	Key     *ecdsa.PrivateKey
	ID      string
	Drivers map[string]bool
}

var Subject = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

func loadSigning() (*Signing, error) {
	id := os.Getenv("JWT_KEY_ID")
	if !regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$").MatchString(id) {
		return nil, errors.New("invalid JWT_KEY_ID")
	}
	key, err := jwt.ParseECPrivateKeyFromPEM([]byte(os.Getenv("JWT_PRIVATE_KEY")))
	if err != nil || key == nil || key.Curve != elliptic.P256() {
		return nil, errors.New("JWT_PRIVATE_KEY requires P-256 PEM")
	}
	signing := &Signing{Key: key, ID: id, Drivers: map[string]bool{}}
	if ids := os.Getenv("DRIVER_USER_IDS"); ids != "" {
		for _, sub := range strings.Split(ids, ",") {
			if !Subject.MatchString(sub) {
				return nil, errors.New("invalid DRIVER_USER_IDS")
			}
			signing.Drivers[sub] = true
		}
	}
	return signing, nil
}
