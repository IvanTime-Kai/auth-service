package handler

import (
	"net/http"

	"github.com/IvantimeKai/auth-service/internal/application/auth"
)

type OAuthHandler struct {
	svc *auth.Service
}

func NewOAuthHandler(svc *auth.Service) *OAuthHandler {
	return &OAuthHandler{
		svc: svc,
	}
}

func (h *OAuthHandler) GoogleLogin(w http.ResponseWriter, r *http.Request) {
	url, state, err := h.svc.GetGoogleAuthURL()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate auth url")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "oauth_state",
		Value:    state,
		HttpOnly: true,
		MaxAge:   600,
	})

	http.Redirect(w, r, url, http.StatusTemporaryRedirect)
}

func (h *OAuthHandler) GoogleCallback(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("oauth_state")
	if err != nil || cookie.Value != r.URL.Query().Get("state") {
		writeError(w, http.StatusBadRequest, "invalid state")
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		writeError(w, http.StatusBadRequest, "code is required")
		return
	}

	output, err := h.svc.HandleGoogleCallback(r.Context(), code)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, output)
}
