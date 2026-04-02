package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/IvantimeKai/auth-service/internal/domain/verification"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

func (s *Service) ForgotPassword(ctx context.Context, email string) error {
	u, err := s.userRepo.FindByEmail(ctx, email)

	if err != nil {
		return err
	}

	// delete old token
	s.verificationRepo.DeleteByUserIDAndType(ctx, u.ID, verification.TypePasswordReset)

	// create new token
	rawToken, tokenHash, err := generateVerificationToken()

	if err != nil {
		return err
	}

	t := &verification.Token{
		ID:        uuid.New(),
		UserID:    u.ID,
		TokenHash: tokenHash,
		Type:      verification.TypePasswordReset,
		ExpiresAt: time.Now().Add(passwordResetDuration),
	}

	if err := s.verificationRepo.Create(ctx, t); err != nil {
		return nil
	}

	go func() {
		s.mailer.SendPasswordResetEmail(u.Email, rawToken)
	}()

	return nil
}

func (s *Service) ResetPassword(ctx context.Context, rawToken string, newPassword string) error {
	hash := sha256.Sum256([]byte(rawToken))
	tokenHash := hex.EncodeToString(hash[:])

	t, err := s.verificationRepo.FindByTokenHash(ctx, tokenHash, verification.TypePasswordReset)
	if err != nil {
		return err
	}

	if t.IsExpired() {
		s.tokenRepo.DeleteByTokenHash(ctx, tokenHash)
		return fmt.Errorf("token expired")
	}

	passwordHash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return err
	}

	u, err := s.userRepo.FindByID(ctx, t.UserID)
	if err != nil {
		return err
	}

	u.PasswordHash = string(passwordHash)
	if err := s.userRepo.Update(ctx, u); err != nil {
		return err
	}

	s.verificationRepo.DeleteByTokenHash(ctx, tokenHash)
	s.tokenRepo.DeleteByUserID(ctx, u.ID)

	return nil
}
