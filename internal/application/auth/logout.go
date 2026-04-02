package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/google/uuid"
)

func (s *Service) Logout(ctx context.Context, rawRefreshToken, rawAccessToken string) error {
	// remove refresh token from DB
	hash := sha256.Sum256([]byte(rawRefreshToken))
	tokenHash := hex.EncodeToString(hash[:])
	if err := s.tokenRepo.DeleteByTokenHash(ctx, tokenHash); err != nil {
		return fmt.Errorf("logout failed: %w", err)
	}

	// Blacklist access token - tính TTL còn lại
	claims, err := s.VerifyAccessToken(rawAccessToken)
	if err == nil {
		ttl := time.Until(claims.ExpiresAt.Time)
		if ttl > 0 {
			s.blacklistRepo.Add(ctx, rawAccessToken, ttl)
		}
	}
	return nil
}

func (s *Service) LogoutAll(ctx context.Context, userID, rawAccessToken string) error {
	uid, err := uuid.Parse(userID)
	if err != nil {
		return fmt.Errorf("invalid user id: %w", err)
	}

	// remove all refresh token
	if err := s.tokenRepo.DeleteByUserID(ctx, uid); err != nil {
		return fmt.Errorf("logout all failed: %w", err)
	}

	// black list
	claims, err := s.VerifyAccessToken(rawAccessToken)
	if err == nil {
		ttl := time.Until(claims.ExpiresAt.Time)
		if ttl > 0 {
			s.blacklistRepo.Add(ctx, rawAccessToken, ttl)
		}
	}
	return nil
}

func (s *Service) IsBlacklisted(ctx context.Context, token string) (bool, error) {
	return s.blacklistRepo.IsBlackListed(ctx, token)
}
