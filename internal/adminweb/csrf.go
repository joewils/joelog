package adminweb

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"time"
)

type csrfProtection struct {
	secure bool
}

func (protection csrfProtection) cookieName() string {
	if protection.secure {
		return "__Host-joeffl_admin_csrf"
	}
	return "joeffl_admin_csrf"
}

func (protection csrfProtection) token(response http.ResponseWriter, request *http.Request) (string, error) {
	if cookie, err := request.Cookie(protection.cookieName()); err == nil {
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
		Name: protection.cookieName(), Value: token, Path: "/", MaxAge: int((2 * time.Hour).Seconds()),
		HttpOnly: true, Secure: protection.secure, SameSite: http.SameSiteStrictMode,
	})
	return token, nil
}

func (protection csrfProtection) valid(request *http.Request) bool {
	cookie, err := request.Cookie(protection.cookieName())
	if err != nil {
		return false
	}
	token := request.PostFormValue("csrf_token")
	return len(token) > 0 && len(token) == len(cookie.Value) && subtle.ConstantTimeCompare([]byte(token), []byte(cookie.Value)) == 1
}
