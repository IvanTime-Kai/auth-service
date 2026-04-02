package postgres

import (
	"context"

	"github.com/IvantimeKai/auth-service/internal/domain/user"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type UserRepository struct {
	db *pgxpool.Pool
}

func NewUserRepository(db *pgxpool.Pool) *UserRepository {
	return &UserRepository{
		db: db,
	}
}

func (r *UserRepository) Create(ctx context.Context, u *user.User) error {
	query := `
		INSERT INTO users (id, email, password_hash, full_name, is_verified, google_id, avatar_url, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, NOW(), NOW())
		RETURNING created_at, updated_at
	`

	return r.db.QueryRow(ctx, query, u.ID, u.Email, u.PasswordHash, u.FullName, u.IsVerified, u.GoogleID, u.AvatarURL).Scan(&u.CreatedAt, &u.UpdatedAt)
}

func (r *UserRepository) FindByEmail(ctx context.Context, email string) (*user.User, error) {
	query := `
		SELECT id, email, password_hash, full_name, is_verified, google_id, avatar_url, created_at, updated_at
		FROM users WHERE email = $1
	`

	u := &user.User{}
	err := r.db.QueryRow(ctx, query, email).Scan(
		&u.ID, &u.Email, &u.PasswordHash, &u.FullName, &u.IsVerified,
		&u.GoogleID, &u.AvatarURL, &u.CreatedAt, &u.UpdatedAt,
	)

	if err != nil {
		return nil, err
	}

	return u, nil
}

func (r *UserRepository) FindByID(ctx context.Context, id uuid.UUID) (*user.User, error) {
	query := `
		SELECT id, email, password_hash, full_name, is_verified, google_id, avatar_url, created_at, updated_at
		FROM users WHERE id = $1
	`

	u := &user.User{}
	err := r.db.QueryRow(ctx, query, id).Scan(
		&u.ID, &u.Email, &u.PasswordHash, &u.FullName, &u.IsVerified,
		&u.GoogleID, &u.AvatarURL, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return u, nil
}

func (r *UserRepository) FindByGoogleID(ctx context.Context, googleID string) (*user.User, error) {
	query := `
		SELECT id, email, password_hash, full_name, is_verified, google_id, avatar_url, created_at, updated_at
		FROM users WHERE google_id = $1
	`
	u := &user.User{}
	err := r.db.QueryRow(ctx, query, googleID).Scan(
		&u.ID, &u.Email, &u.PasswordHash, &u.FullName, &u.IsVerified,
		&u.GoogleID, &u.AvatarURL, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}

	return u, nil
}

func (r *UserRepository) Update(ctx context.Context, u *user.User) error {
	query := `
		UPDATE users
		SET email = $1, password_hash = $2, full_name = $3,
				is_verified = $4, google_id = $5, avatar_url = $6, updated_at = NOW()
		WHERE id = $7
		RETURNING updated_at
	`
	return r.db.QueryRow(ctx, query, u.Email, u.PasswordHash, u.FullName, u.IsVerified, u.GoogleID, u.AvatarURL, u.ID).Scan(&u.UpdatedAt)
}
