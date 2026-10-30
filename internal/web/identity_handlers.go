package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"html/template"
	"image/png"
	"net/http"
	"net/url"
	"strings"

	"github.com/joewils/joeffl/internal/identity"
	"github.com/pquerna/otp"
)

type verificationPageData struct {
	CSRFToken      string
	DevelopmentURL string
	Error          string
	Message        string
	Token          string
}

type passwordResetPageData struct {
	CSRFToken      string
	DevelopmentURL string
	Error          string
	Message        string
	Token          string
}

type mfaPageData struct {
	CSRFToken     string
	Enabled       bool
	Secret        string
	QRCode        template.URL
	Error         string
	RecoveryCodes []string
}

func (handlers *authHandlers) registerIdentityLifecycle(mux *http.ServeMux) {
	mux.Handle("GET /verify-email", handlers.requireUser(http.HandlerFunc(handlers.showEmailVerification)))
	mux.Handle("POST /verify-email/send", handlers.requireUser(http.HandlerFunc(handlers.sendEmailVerification)))
	mux.HandleFunc("GET /verify-email/confirm/{token}", handlers.showEmailVerificationConfirmation)
	mux.HandleFunc("POST /verify-email/confirm/{token}", handlers.confirmEmailVerification)
	mux.HandleFunc("GET /forgot-password", handlers.showForgotPassword)
	mux.HandleFunc("POST /forgot-password", handlers.requestPasswordReset)
	mux.HandleFunc("GET /reset-password/{token}", handlers.showPasswordReset)
	mux.HandleFunc("POST /reset-password/{token}", handlers.resetPassword)
	mux.Handle("GET /account/mfa", handlers.requireUser(handlers.requireVerified(http.HandlerFunc(handlers.showMFA))))
	mux.Handle("POST /account/mfa/enroll", handlers.requireUser(handlers.requireVerified(http.HandlerFunc(handlers.beginMFA))))
	mux.Handle("POST /account/mfa/confirm", handlers.requireUser(handlers.requireVerified(http.HandlerFunc(handlers.confirmMFA))))
}

func (handlers *authHandlers) showEmailVerification(response http.ResponseWriter, request *http.Request) {
	user := currentUser(request.Context())
	if user.EmailVerifiedAt.Valid {
		http.Redirect(response, request, "/app", http.StatusSeeOther)
		return
	}
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	data := verificationPageData{CSRFToken: token}
	if handlers.exposeDevTokens {
		developmentToken := request.URL.Query().Get("development_token")
		if _, err := identityTokenPathValue(developmentToken); err == nil {
			data.DevelopmentURL = "/verify-email/confirm/" + developmentToken
		}
	}
	handlers.render(response, http.StatusOK, "verify-email", data)
}

func (handlers *authHandlers) sendEmailVerification(response http.ResponseWriter, request *http.Request) {
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	user := currentUser(request.Context())
	developmentToken, err := handlers.deliverEmailVerification(request.Context(), user)
	if err != nil {
		handlers.logger.Error("deliver email verification", "request_id", RequestID(request.Context()), "error", err)
		handlers.renderVerification(response, request, http.StatusServiceUnavailable, "Verification email could not be sent. Try again.", "", "")
		return
	}
	developmentURL := ""
	if developmentToken != "" {
		developmentURL = "/verify-email/confirm/" + developmentToken
	}
	handlers.renderVerification(response, request, http.StatusOK, "", "Verification email sent.", developmentURL)
}

func (handlers *authHandlers) showEmailVerificationConfirmation(response http.ResponseWriter, request *http.Request) {
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	handlers.render(response, http.StatusOK, "confirm-email", verificationPageData{CSRFToken: token, Token: request.PathValue("token")})
}

func (handlers *authHandlers) confirmEmailVerification(response http.ResponseWriter, request *http.Request) {
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	if err := handlers.auth.VerifyEmail(request.Context(), request.PathValue("token")); err != nil {
		token, tokenErr := handlers.csrf.token(response, request)
		if tokenErr != nil {
			http.Error(response, "create form token", http.StatusInternalServerError)
			return
		}
		handlers.render(response, http.StatusUnprocessableEntity, "confirm-email", verificationPageData{CSRFToken: token, Token: request.PathValue("token"), Error: identity.ErrInvalidIdentityToken.Error()})
		return
	}
	if resumed, err := handlers.resumeMCPAuthorization(response, request); err != nil {
		http.Error(response, err.Error(), http.StatusBadRequest)
		return
	} else if resumed {
		return
	}
	http.Redirect(response, request, "/app", http.StatusSeeOther)
}

func (handlers *authHandlers) showForgotPassword(response http.ResponseWriter, request *http.Request) {
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	handlers.render(response, http.StatusOK, "forgot-password", passwordResetPageData{CSRFToken: token})
}

func (handlers *authHandlers) requestPasswordReset(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 16<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	reset, err := handlers.auth.IssuePasswordReset(request.Context(), request.PostFormValue("email"))
	developmentURL := ""
	if err == nil && reset.Token != "" {
		resetURL := handlers.publicBaseURL + "/reset-password/" + reset.Token
		if handlers.mailer != nil {
			err = handlers.mailer.Send(request.Context(), strings.ToLower(strings.TrimSpace(request.PostFormValue("email"))), "Reset your JoeLog password", "Open this link to reset your password:\n\n"+resetURL)
		}
		if handlers.exposeDevTokens {
			developmentURL = "/reset-password/" + reset.Token
		}
	}
	if err != nil {
		handlers.logger.Error("deliver password reset", "request_id", RequestID(request.Context()), "error", err)
	}
	token, tokenErr := handlers.csrf.token(response, request)
	if tokenErr != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	handlers.render(response, http.StatusOK, "forgot-password", passwordResetPageData{
		CSRFToken:      token,
		DevelopmentURL: developmentURL,
		Message:        "If that account exists, a password reset link has been sent.",
	})
}

func (handlers *authHandlers) showPasswordReset(response http.ResponseWriter, request *http.Request) {
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	handlers.render(response, http.StatusOK, "reset-password", passwordResetPageData{CSRFToken: token, Token: request.PathValue("token")})
}

func (handlers *authHandlers) resetPassword(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 16<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	err := handlers.auth.ResetPassword(request.Context(), request.PathValue("token"), request.PostFormValue("password"))
	if err != nil {
		token, tokenErr := handlers.csrf.token(response, request)
		if tokenErr != nil {
			http.Error(response, "create form token", http.StatusInternalServerError)
			return
		}
		message := err.Error()
		if errors.Is(err, identity.ErrInvalidIdentityToken) {
			message = identity.ErrInvalidIdentityToken.Error()
		}
		handlers.render(response, http.StatusUnprocessableEntity, "reset-password", passwordResetPageData{CSRFToken: token, Token: request.PathValue("token"), Error: message})
		return
	}
	handlers.clearSessionCookie(response)
	http.Redirect(response, request, "/login", http.StatusSeeOther)
}

func (handlers *authHandlers) showMFA(response http.ResponseWriter, request *http.Request) {
	enabled, err := handlers.auth.MFAEnabled(request.Context(), currentUser(request.Context()).ID)
	if err != nil {
		http.Error(response, "load MFA settings", http.StatusInternalServerError)
		return
	}
	handlers.renderMFA(response, request, http.StatusOK, mfaPageData{Enabled: enabled})
}

func (handlers *authHandlers) beginMFA(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 16<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	enrollment, err := handlers.auth.BeginMFAEnrollment(request.Context(), currentUser(request.Context()).ID, request.PostFormValue("password"))
	if err != nil {
		handlers.renderMFA(response, request, http.StatusUnprocessableEntity, mfaPageData{Error: err.Error()})
		return
	}
	qrCode, err := qrCodeDataURL(enrollment.URI)
	if err != nil {
		http.Error(response, "create MFA QR code", http.StatusInternalServerError)
		return
	}
	handlers.renderMFA(response, request, http.StatusOK, mfaPageData{Secret: enrollment.Secret, QRCode: template.URL(qrCode)})
}

func (handlers *authHandlers) confirmMFA(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 16<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	recoveryCodes, err := handlers.auth.ConfirmMFAEnrollment(request.Context(), currentUser(request.Context()).ID, request.PostFormValue("code"))
	if err != nil {
		handlers.renderMFA(response, request, http.StatusUnprocessableEntity, mfaPageData{Error: err.Error()})
		return
	}
	handlers.renderMFA(response, request, http.StatusOK, mfaPageData{Enabled: true, RecoveryCodes: recoveryCodes})
}

func (handlers *authHandlers) deliverEmailVerification(ctx context.Context, user identity.User) (string, error) {
	verification, err := handlers.auth.IssueEmailVerification(ctx, user.ID)
	if err != nil {
		return "", err
	}
	verificationURL := handlers.publicBaseURL + "/verify-email/confirm/" + verification.Token
	if handlers.mailer != nil {
		if err := handlers.mailer.Send(ctx, user.Email, "Verify your JoeLog email", "Open this link to verify your email address:\n\n"+verificationURL); err != nil {
			return "", err
		}
	} else if !handlers.exposeDevTokens {
		return "", errors.New("email delivery is unavailable")
	}
	if handlers.exposeDevTokens {
		return verification.Token, nil
	}
	return "", nil
}

func (handlers *authHandlers) verificationRedirect(developmentToken string) string {
	if developmentToken == "" {
		return "/verify-email"
	}
	return "/verify-email?development_token=" + url.QueryEscape(developmentToken)
}

func (handlers *authHandlers) renderVerification(response http.ResponseWriter, request *http.Request, status int, message, notice, developmentURL string) {
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	handlers.render(response, status, "verify-email", verificationPageData{CSRFToken: token, Error: message, Message: notice, DevelopmentURL: developmentURL})
}

func (handlers *authHandlers) renderMFA(response http.ResponseWriter, request *http.Request, status int, data mfaPageData) {
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	data.CSRFToken = token
	handlers.render(response, status, "mfa", data)
}

func qrCodeDataURL(uri string) (string, error) {
	key, err := otp.NewKeyFromURL(uri)
	if err != nil {
		return "", err
	}
	image, err := key.Image(220, 220)
	if err != nil {
		return "", err
	}
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, image); err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(encoded.Bytes()), nil
}

func identityTokenPathValue(token string) (string, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decoded) != 32 {
		return "", errors.New("invalid token")
	}
	return token, nil
}
