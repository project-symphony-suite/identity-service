package testkeys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
func Configure(t *testing.T) {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(Key(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("JWT_PRIVATE_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})))
	t.Setenv("JWT_KEY_ID", "test")
	t.Setenv("DRIVER_USER_IDS", "")
	t.Setenv("JWT_PREVIOUS_KEY_ID", "")
	t.Setenv("JWT_PREVIOUS_PUBLIC_KEY", "")
}
