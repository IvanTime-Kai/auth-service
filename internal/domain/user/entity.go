package user

import (
	"time"

	"github.com/google/uuid"
)

type User struct {
	ID           uuid.UUID
	Email        string
	PasswordHash string
	FullName     string
	IsVerified   bool
	GoogleID     *string
	AvatarURL    *string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

func (u *User) IsPasswordSet() bool {
	return u.PasswordHash != ""
}

func (u *User) Verify() {
	u.IsVerified = true
	u.UpdatedAt = time.Now()
}

func (u *User) IsOAuthUser() bool {
	return u.GoogleID != nil
}
