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
	Key         *ecdsa.PrivateKey
	ID          string
	Drivers     map[string]bool
	PreviousID  string
	PreviousKey *ecdsa.PublicKey
}

var Subject = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

var keyIDPattern = regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")

func loadSigning() (*Signing, error) {
	id := os.Getenv("JWT_KEY_ID")
	if !keyIDPattern.MatchString(id) {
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
	if err := signing.loadPreviousKey(); err != nil {
		return nil, err
	}
	return signing, nil
}

func (signing *Signing) loadPreviousKey() error {
	previousID := os.Getenv("JWT_PREVIOUS_KEY_ID")
	raw := os.Getenv("JWT_PREVIOUS_PUBLIC_KEY")
	if previousID == "" && raw == "" {
		return nil
	}
	if !keyIDPattern.MatchString(previousID) || previousID == signing.ID {
		return errors.New("invalid JWT_PREVIOUS_KEY_ID")
	}
	publicKey, err := jwt.ParseECPublicKeyFromPEM([]byte(raw))
	if err != nil || publicKey == nil || publicKey.Curve != elliptic.P256() || publicKey.Equal(&signing.Key.PublicKey) {
		return errors.New("JWT_PREVIOUS_PUBLIC_KEY must be a distinct P-256 public key")
	}
	signing.PreviousID = previousID
	signing.PreviousKey = publicKey
	return nil
}
