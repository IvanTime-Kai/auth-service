package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"github.com/IvantimeKai/auth-service/internal/domain/user"
	"github.com/IvantimeKai/auth-service/internal/infrastructure/oauth"
	"github.com/google/uuid"
)

type GoogleProvider interface {
	GetAuthUrl(state string) string
	GetUserInfo(ctx context.Context, code string) (*oauth.GoogleUserInfo, error)
}

func (s *Service) GetGoogleAuthURL() (url string, state string, err error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}

	state = hex.EncodeToString(b)
	url = s.googleProvider.GetAuthUrl(state)

	return url, state, nil
}

func (s *Service) HandleGoogleCallback(ctx context.Context, code string) (*AuthOutput, error) {
	googleUser, err := s.googleProvider.GetUserInfo(ctx, code)
	if err != nil {
		return nil, fmt.Errorf("get google user info: %w", err)
	}

	u, err := s.userRepo.FindByGoogleID(ctx, googleUser.ID)
	if err != nil {
		u, err = s.userRepo.FindByEmail(ctx, googleUser.Email)
		if err != nil {
			u, err = s.createGoogleUser(ctx, googleUser)
			if err != nil {
				return nil, err
			}
		} else {
			u.GoogleID = &googleUser.ID
			u.AvatarURL = &googleUser.Picture
			u.IsVerified = true
			if err := s.userRepo.Update(ctx, u); err != nil {
				return nil, fmt.Errorf("link google account: %w", err)
			}
		}
	}

	return s.generateTokens(ctx, u)
}

func (s *Service) createGoogleUser(ctx context.Context, googleUser *oauth.GoogleUserInfo) (*user.User, error) {
	u := &user.User{
		ID:         uuid.New(),
		Email:      googleUser.Email,
		FullName:   googleUser.Name,
		GoogleID:   &googleUser.ID,
		AvatarURL:  &googleUser.Picture,
		IsVerified: true,
	}

	if err := s.userRepo.Create(ctx, u); err != nil {
		return nil, fmt.Errorf("create google user: %w", err)
	}

	return u, nil
}
