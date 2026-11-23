package web

import (
	"errors"
	"net/http"
	"net/url"
	"time"
)

const mcpReturnCookie = "joelog_mcp_authorization_return"

func (handlers *authHandlers) rememberMCPAuthorization(w http.ResponseWriter, r *http.Request) error {
	if handlers.mcpOAuth == nil || r.Method != http.MethodGet || r.URL.Path != "/oauth/authorize" {
		return nil
	}
	if len(r.URL.RequestURI()) > 8192 {
		return errors.New("authorization request is too large; request fewer capabilities")
	}
	if _, err := handlers.mcpOAuth.ValidateAuthorizationRequest(r); err != nil {
		return errors.New("invalid authorization request")
	}
	token, err := handlers.mcpOAuth.SaveAuthorizationReturn(r.Context(), r.URL.RequestURI())
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: mcpReturnCookie, Value: token,
		Path: "/", MaxAge: 300, Expires: time.Now().Add(5 * time.Minute),
		HttpOnly: true, Secure: handlers.secureCookies, SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func (handlers *authHandlers) resumeMCPAuthorization(w http.ResponseWriter, r *http.Request) (bool, error) {
	cookie, err := r.Cookie(mcpReturnCookie)
	if errors.Is(err, http.ErrNoCookie) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	http.SetCookie(w, &http.Cookie{Name: mcpReturnCookie, Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: handlers.secureCookies, SameSite: http.SameSiteLaxMode})
	if handlers.mcpOAuth == nil || len(cookie.Value) != 43 {
		return false, errors.New("pending authorization is invalid; restart the client connection")
	}
	raw, err := handlers.mcpOAuth.ConsumeAuthorizationReturn(r.Context(), cookie.Value)
	if err != nil {
		return false, errors.New("pending authorization is invalid; restart the client connection")
	}
	target, err := url.Parse(raw)
	if err != nil || target.IsAbs() || target.Host != "" || target.Path != "/oauth/authorize" || target.Fragment != "" {
		return false, errors.New("pending authorization is invalid; restart the client connection")
	}
	validation := r.Clone(r.Context())
	validation.Method, validation.URL, validation.Form, validation.PostForm = http.MethodGet, target, nil, nil
	if _, err := handlers.mcpOAuth.ValidateAuthorizationRequest(validation); err != nil {
		return false, errors.New("pending authorization is invalid; restart the client connection")
	}
	http.Redirect(w, r, target.RequestURI(), http.StatusSeeOther)
	return true, nil
}
