package postgres

import (
	"context"

	"github.com/IvantimeKai/auth-service/internal/domain/verification"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type VerificationRepository struct {
	db *pgxpool.Pool
}

func NewVerificationRepository(db *pgxpool.Pool) *VerificationRepository {
	return &VerificationRepository{
		db: db,
	}
}

func (r *VerificationRepository) Create(ctx context.Context, t *verification.Token) error {
	query := `
		INSERT INTO verification_tokens (id, user_id, token_hash, type, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, NOW())
    RETURNING created_at
	`
	return r.db.QueryRow(ctx, query,
		t.ID, t.UserID, t.TokenHash, t.Type, t.ExpiresAt,
	).Scan(&t.CreatedAt)
}

func (r *VerificationRepository) FindByTokenHash(ctx context.Context, hash string, tokenType verification.TokenType) (*verification.Token, error) {
	query := `
        SELECT id, user_id, token_hash, type, expires_at, created_at
        FROM verification_tokens
        WHERE token_hash = $1 AND type = $2
    `
	t := &verification.Token{}
	err := r.db.QueryRow(ctx, query, hash, tokenType).Scan(
		&t.ID, &t.UserID, &t.TokenHash, &t.Type, &t.ExpiresAt, &t.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return t, nil
}

func (r *VerificationRepository) DeleteByUserIDAndType(ctx context.Context, userID uuid.UUID, tokenType verification.TokenType) error {
	_, err := r.db.Exec(ctx,
		`DELETE FROM verification_tokens WHERE user_id = $1 AND type = $2`,
		userID, tokenType,
	)
	return err
}

func (r *VerificationRepository) DeleteByTokenHash(ctx context.Context, hash string) error {
	_, err := r.db.Exec(ctx,
		`DELETE FROM verification_tokens WHERE token_hash = $1`,
		hash,
	)
	return err
}
