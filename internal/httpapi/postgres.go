package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/argon2"
)

// PostgresRepository stores identity users and password credentials in the service-owned database.
type PostgresRepository struct {
	pool *pgxpool.Pool
}

// NewPostgresRepository creates a connection pool and verifies the service database is reachable.
func NewPostgresRepository(ctx context.Context, databaseURL string) (*PostgresRepository, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return &PostgresRepository{pool: pool}, nil
}

// Close releases the underlying PostgreSQL connection pool.
func (s *PostgresRepository) Close() { s.pool.Close() }

func (s *PostgresRepository) Ready() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return s.pool.Ping(ctx)
}

func (s *PostgresRepository) IssueRefresh(userID, tokenHash string, expires time.Time) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := s.pool.Exec(ctx,
		"INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3)",
		userID, tokenHash, expires,
	)
	return err
}

func (s *PostgresRepository) RotateRefresh(oldHash, newHash string, expires time.Time) (string, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return "", false, err
	}
	defer func() {
		if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			slog.Error("rollback failed", "error", err)
		}
	}()
	var tokenID, userID string
	err = tx.QueryRow(ctx, `
		SELECT t.id::text, t.user_id::text FROM refresh_tokens t
		JOIN users u ON u.id = t.user_id
		WHERE t.token_hash = $1 AND t.revoked_at IS NULL AND t.expires_at > now()
		  AND u.status = 'ACTIVE' FOR UPDATE OF t`, oldHash).Scan(&tokenID, &userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	var replacementID string
	err = tx.QueryRow(ctx,
		"INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3) RETURNING id::text",
		userID, newHash, expires,
	).Scan(&replacementID)
	if err != nil {
		return "", false, err
	}
	if _, err = tx.Exec(ctx, "UPDATE refresh_tokens SET revoked_at = now(), replaced_by = $2 WHERE id = $1",
		tokenID, replacementID); err != nil {
		return "", false, err
	}
	if err = tx.Commit(ctx); err != nil {
		return "", false, err
	}
	return userID, true, nil
}

func (s *PostgresRepository) RevokeRefresh(tokenHash string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := s.pool.Exec(ctx,
		"UPDATE refresh_tokens SET revoked_at = now() WHERE token_hash = $1 AND revoked_at IS NULL", tokenHash)
	return err
}

func (s *PostgresRepository) Create(email, name, password string) (User, error) {
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return User{}, err
	}
	hash := argon2.IDKey([]byte(password), salt[:], 1, 64*1024, 4, 32)
	encoded := base64.RawStdEncoding.EncodeToString(salt[:]) + ":" + base64.RawStdEncoding.EncodeToString(hash)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return User{}, err
	}
	defer func() {
		if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			slog.Error("rollback failed", "error", err)
		}
	}()
	var user User
	err = tx.QueryRow(ctx,
		"INSERT INTO users (email, display_name) VALUES ($1, $2) RETURNING id::text, email, display_name",
		email, name,
	).Scan(&user.ID, &user.Email, &user.Name)
	if err != nil {
		var pgError *pgconn.PgError
		if errors.As(err, &pgError) && pgError.Code == "23505" && pgError.ConstraintName == "users_email_uq" {
			return User{}, errEmailExists
		}
		return User{}, err
	}
	if _, err = tx.Exec(ctx,
		"INSERT INTO user_credentials (user_id, password_hash) VALUES ($1, $2)", user.ID, encoded,
	); err != nil {
		return User{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return User{}, err
	}
	user.passwordSalt = salt[:]
	user.passwordHash = hash
	return user, nil
}

func (s *PostgresRepository) ByEmail(email string) (User, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return s.find(ctx,
		"SELECT u.id::text, u.email, u.display_name, c.password_hash FROM users u JOIN user_credentials c ON c.user_id=u.id WHERE u.email=$1 AND u.status='ACTIVE'",
		email,
	)
}

func (s *PostgresRepository) ByID(id string) (User, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return s.find(ctx,
		"SELECT u.id::text, u.email, u.display_name, c.password_hash FROM users u JOIN user_credentials c ON c.user_id=u.id WHERE u.id=$1 AND u.status='ACTIVE'",
		id,
	)
}

func (s *PostgresRepository) find(ctx context.Context, query string, value string) (User, bool, error) {
	var user User
	var storedHash string
	err := s.pool.QueryRow(ctx, query, value).Scan(&user.ID, &user.Email, &user.Name, &storedHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, false, nil
	}
	if err != nil {
		return User{}, false, err
	}
	parts := splitPasswordHash(storedHash)
	if len(parts) != 2 {
		return User{}, false, errors.New("invalid stored password hash")
	}
	user.passwordSalt, err = base64.RawStdEncoding.DecodeString(parts[0])
	if err != nil {
		return User{}, false, err
	}
	user.passwordHash, err = base64.RawStdEncoding.DecodeString(parts[1])
	if err != nil {
		return User{}, false, err
	}
	return user, true, nil
}

func splitPasswordHash(value string) []string {
	for i := range value {
		if value[i] == ':' {
			return []string{value[:i], value[i+1:]}
		}
	}
	return nil
}
