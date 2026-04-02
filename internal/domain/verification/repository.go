package verification

import (
	"context"

	"github.com/google/uuid"
)

type Repository interface {
	Create(ctx context.Context, token *Token) error
	FindByTokenHash(ctx context.Context, hash string, tokenType TokenType) (*Token, error)
	DeleteByUserIDAndType(ctx context.Context, userID uuid.UUID, tokenType TokenType) error
	DeleteByTokenHash(ctx context.Context, hash string) error
}
