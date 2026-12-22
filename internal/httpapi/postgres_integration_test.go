//go:build integration

package httpapi

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestPostgresRepositoryPersistsRegistrationAndRejectsDuplicate(t *testing.T) {
	databaseURL := os.Getenv("IDENTITY_DATABASE_URL")
	if databaseURL == "" {
		t.Fatal("IDENTITY_DATABASE_URL must point to the local Identity test database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	repository, err := NewPostgresRepository(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(repository.Close)
	email := fmt.Sprintf("phase4-%d@example.test", time.Now().UnixNano())
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cleanupCancel()
		_, _ = repository.pool.Exec(cleanupCtx, "DELETE FROM users WHERE email=$1", email)
	})

	created, err := repository.Create(email, "Synthetic Integration User", "phase4-test-password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.Create(email, "Synthetic Integration User", "phase4-test-password"); err != errEmailExists {
		t.Fatalf("duplicate registration error = %v, want errEmailExists", err)
	}
	byEmail, found, err := repository.ByEmail(email)
	if err != nil || !found || byEmail.ID != created.ID {
		t.Fatalf("ByEmail() = (%+v, %t, %v), want created user", byEmail, found, err)
	}
	byID, found, err := repository.ByID(created.ID)
	if err != nil || !found || byID.Email != email {
		t.Fatalf("ByID() = (%+v, %t, %v), want created user", byID, found, err)
	}
}
