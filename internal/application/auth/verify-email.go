package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/IvantimeKai/auth-service/internal/domain/verification"
	"github.com/google/uuid"
)

const (
	verificationTokenDuration = 24 * time.Hour
	passwordResetDuration     = 1 * time.Hour
)

type Mailer interface {
	SendVerificationEmail(to string, token string) error
	SendPasswordResetEmail(to string, token string) error
}

func (s *Service) SendVerificationEmail(ctx context.Context, userID string) error {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return fmt.Errorf("invalid user id: %w", err)
	}

	u, err := s.userRepo.FindByID(ctx, uid)
	if err != nil {
		return fmt.Errorf("user not found: %w", err)
	}

	if u.IsVerified {
		return fmt.Errorf("email already verified")
	}

	s.verificationRepo.DeleteByUserIDAndType(ctx, uid, verification.TypeEmailVerification)

	// Create New Token
	rawToken, tokenHash, err := generateVerificationToken()
	if err != nil {
		return err
	}

	t := &verification.Token{
		ID:        uuid.New(),
		UserID:    uid,
		TokenHash: tokenHash,
		Type:      verification.TypeEmailVerification,
		ExpiresAt: time.Now().Add(verificationTokenDuration),
	}

	if err := s.verificationRepo.Create(ctx, t); err != nil {
		return fmt.Errorf("create verification token: %w", err)
	}

	// Send mail asynchronous
	go s.mailer.SendVerificationEmail(u.Email, rawToken)

	return nil
}

func (s *Service) VerifyEmail(ctx context.Context, rawToken string) error {
	hash := sha256.Sum256([]byte(rawToken))
	tokenHash := hex.EncodeToString(hash[:])

	t, err := s.verificationRepo.FindByTokenHash(ctx, tokenHash, verification.TypeEmailVerification)
	if err != nil {
		return fmt.Errorf("invalid token")
	}

	if t.IsExpired() {
		s.verificationRepo.DeleteByTokenHash(ctx, tokenHash)
		return fmt.Errorf("token expired")
	}

	// Update user is_verified
	u, err := s.userRepo.FindByID(ctx, t.UserID)
	if err != nil {
		return fmt.Errorf("user not found")
	}

	u.Verify()
	if err := s.userRepo.Update(ctx, u); err != nil {
		return fmt.Errorf("update user: %w", err)
	}

	// Xóa token sau khi dùng — one-time use
	s.verificationRepo.DeleteByTokenHash(ctx, tokenHash)

	return nil
}

func generateVerificationToken() (rawToken string, tokenHash string, err error) {
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return "", "", err
	}
	rawToken = hex.EncodeToString(b)
	hash := sha256.Sum256([]byte(rawToken))
	tokenHash = hex.EncodeToString(hash[:])
	return rawToken, tokenHash, nil
}
