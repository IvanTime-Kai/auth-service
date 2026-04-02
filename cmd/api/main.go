package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/IvantimeKai/auth-service/internal/application/auth"
	"github.com/IvantimeKai/auth-service/internal/infrastructure/email"
	"github.com/IvantimeKai/auth-service/internal/infrastructure/oauth"
	"github.com/IvantimeKai/auth-service/internal/infrastructure/postgres"
	redisInfra "github.com/IvantimeKai/auth-service/internal/infrastructure/redis"
	"github.com/IvantimeKai/auth-service/internal/interfaces/handler"
	"github.com/IvantimeKai/auth-service/internal/interfaces/middleware"
	"github.com/go-chi/chi/v5"
	chiMiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/joho/godotenv"
	"github.com/redis/go-redis/v9"
)

func main() {
	godotenv.Load()

	db, err := pgxpool.New(context.Background(), os.Getenv("DATABASE_URL"))
	if err != nil {
		log.Fatal("cannot connect to database:", err)
	}
	defer db.Close()

	redisClient := redis.NewClient(&redis.Options{
		Addr: os.Getenv("REDIS_ADDR"),
	})
	defer redisClient.Close()

	// Infrastructure
	userRepo := postgres.NewUserRepository(db)
	tokenRepo := postgres.NewTokenRepository(db)
	blacklistRepo := redisInfra.NewBlacklistRepository(redisClient)
	verificationRepo := postgres.NewVerificationRepository(db)
	mailer := email.NewSMTPMailer()
	googleProvider := oauth.NewGoogleProviderClientID(
		os.Getenv("GOOGLE_CLIENT_ID"),
		os.Getenv("GOOGLE_CLIENT_SECRET"),
		os.Getenv("GOOGLE_REDIRECT_URL"))

	authSvc := auth.NewService(userRepo, tokenRepo, verificationRepo, mailer, os.Getenv("JWT_SECRET"), googleProvider, blacklistRepo)

	authHandler := handler.NewAuthHandler(authSvc)
	oauthHandler := handler.NewOAuthHandler(authSvc)
	authMiddleware := middleware.NewAuthMiddleware(authSvc)

	r := chi.NewRouter()
	r.Use(chiMiddleware.Logger)
	r.Use(chiMiddleware.Recoverer)

	r.Route("/api/auth", func(r chi.Router) {
		r.Post("/register", authHandler.Register)
		r.Post("/login", authHandler.Login)
		r.Post("/refresh", authHandler.Refresh)
		r.Post("/logout", authHandler.Logout)
		r.Post("/forgot-password", authHandler.ForgotPassword)
		r.Post("/reset-password", authHandler.ResetPassword)
		r.Get("/verify-email", authHandler.VerifyEmail)

		// Google OAuth2
		r.Get("/google", oauthHandler.GoogleLogin)
		r.Get("/google/callback", oauthHandler.GoogleCallback)
	})

	r.Group(func(r chi.Router) {
		r.Use(authMiddleware.Authentication)
		r.Get("/api/me", authHandler.Me)
		r.Post("/api/logout-all", authHandler.LogoutAll)
		r.Post("/api/auth/send-verification", authHandler.SendVerificationEmail)
	})

	port := os.Getenv("APP_PORT")
	fmt.Printf("Server running on :%s\n", port)
	log.Fatal(http.ListenAndServe(":"+port, r))
}
