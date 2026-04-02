package auth

import (
	"context"
	"fmt"

	"github.com/IvantimeKai/auth-service/internal/domain/blacklist"
	"github.com/IvantimeKai/auth-service/internal/domain/token"
	"github.com/IvantimeKai/auth-service/internal/domain/user"
	"github.com/IvantimeKai/auth-service/internal/domain/verification"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

type RegisterInput struct {
	Email    string
	Password string
	FullName string
}

type AuthOutput struct {
	AccessToken  string
	RefreshToken string
	User         *user.User
}

type Service struct {
	userRepo         user.Repository
	tokenRepo        token.Repository
	verificationRepo verification.Repository
	jwtSecret        string
	mailer           Mailer
	googleProvider   GoogleProvider
	blacklistRepo    blacklist.Repository
}

func NewService(userRepo user.Repository, tokenRepo token.Repository, verificationRepo verification.Repository, mailer Mailer, jwtSecret string, googleProvider GoogleProvider, blacklistRepo blacklist.Repository) *Service {
	return &Service{
		userRepo:         userRepo,
		tokenRepo:        tokenRepo,
		verificationRepo: verificationRepo,
		jwtSecret:        jwtSecret,
		mailer:           mailer,
		googleProvider:   googleProvider,
		blacklistRepo:    blacklistRepo,
	}
}

func (s *Service) Register(ctx context.Context, input RegisterInput) (*AuthOutput, error) {
	existing, _ := s.userRepo.FindByEmail(ctx, input.Email)

	if existing != nil {
		return nil, fmt.Errorf("email already exists")
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(input.Password), bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}

	u := &user.User{
		ID:           uuid.New(),
		Email:        input.Email,
		FullName:     input.FullName,
		PasswordHash: string(hash),
		IsVerified:   false,
	}

	if err := s.userRepo.Create(ctx, u); err != nil {
		return nil, fmt.Errorf("create user: %w", err)
	}

	return s.generateTokens(ctx, u)
}
