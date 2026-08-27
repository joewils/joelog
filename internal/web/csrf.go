package web

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"time"
)

const csrfCookieName = "joeffl_csrf"

type csrfProtection struct {
	secureCookies bool
}

func (protection csrfProtection) token(response http.ResponseWriter, request *http.Request) (string, error) {
	if cookie, err := request.Cookie(csrfCookieName); err == nil {
		if decoded, decodeErr := base64.RawURLEncoding.DecodeString(cookie.Value); decodeErr == nil && len(decoded) == 32 {
			return cookie.Value, nil
		}
	}

	randomToken := make([]byte, 32)
	if _, err := rand.Read(randomToken); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(randomToken)
	http.SetCookie(response, &http.Cookie{
		Name:     csrfCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int((2 * time.Hour).Seconds()),
		HttpOnly: true,
		Secure:   protection.secureCookies,
		SameSite: http.SameSiteStrictMode,
	})
	return token, nil
}

func (protection csrfProtection) valid(request *http.Request) bool {
	cookie, err := request.Cookie(csrfCookieName)
	if err != nil {
		return false
	}
	formToken := request.PostFormValue("csrf_token")
	if len(cookie.Value) != len(formToken) || len(formToken) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(formToken)) == 1
}
