package middleware

import (
	"context"
	"net/http"
	"strings"

	"github.com/IvantimeKai/auth-service/internal/application/auth"
)

type contextKey string

const UserContextKey contextKey = "user"

type AuthMiddleware struct {
	authSvc *auth.Service
}

func NewAuthMiddleware(authSvc *auth.Service) *AuthMiddleware {
	return &AuthMiddleware{
		authSvc: authSvc,
	}
}

func (m *AuthMiddleware) Authentication(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// get token from header
		authHeader := r.Header.Get("Authorization")

		if authHeader == "" {
			writeError(w, http.StatusUnauthorized, "missing authorization header")
			return
		}

		// From flow "Bearer <token>"
		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || parts[0] != "Bearer" {
			writeError(w, http.StatusUnauthorized, "invalid authorization format")
			return
		}

		rawToken := parts[1]

		// Verify token
		claims, err := m.authSvc.VerifyAccessToken(rawToken)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid or expired token")
			return
		}

		// check black list - token bị logout chưa
		blacklisted, err := m.authSvc.IsBlacklisted(r.Context(), rawToken)
		if err != nil || blacklisted {
			writeError(w, http.StatusUnauthorized, "token has been revoked")
			return
		}

		// set claims into context
		ctx := context.WithValue(r.Context(), UserContextKey, claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write([]byte(`{"error":"` + msg + `"}`))
}
