package verification

import (
	"time"

	"github.com/google/uuid"
)

type TokenType string

const (
	TypeEmailVerification TokenType = "email_verification"
	TypePasswordReset     TokenType = "password_reset"
)

type Token struct {
	ID        uuid.UUID
	UserID    uuid.UUID
	TokenHash string
	Type      TokenType
	ExpiresAt time.Time
	CreatedAt time.Time
}

func (t *Token) IsExpired() bool {
	return time.Now().After(t.ExpiresAt)
}
