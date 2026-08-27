package mail

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
)

type SMTP struct {
	address  string
	host     string
	username string
	password string
	from     string
}

func NewSMTP(address, username, password, from string) (*SMTP, error) {
	address = strings.TrimSpace(address)
	from = strings.TrimSpace(from)
	if address == "" || from == "" {
		return nil, errors.New("SMTP address and sender are required")
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("parse SMTP address: %w", err)
	}
	parsedFrom, err := mail.ParseAddress(from)
	if err != nil {
		return nil, fmt.Errorf("parse SMTP sender: %w", err)
	}
	return &SMTP{address: address, host: host, username: username, password: password, from: parsedFrom.Address}, nil
}

func (mailer *SMTP) Send(ctx context.Context, recipient, subject, text string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	parsedRecipient, err := mail.ParseAddress(recipient)
	if err != nil || parsedRecipient.Address != recipient {
		return errors.New("SMTP recipient must be a canonical email address")
	}
	if strings.ContainsAny(subject, "\r\n") {
		return errors.New("SMTP subject must not contain line breaks")
	}
	var auth smtp.Auth
	if mailer.username != "" {
		auth = smtp.PlainAuth("", mailer.username, mailer.password, mailer.host)
	}
	message := []byte("From: " + mailer.from + "\r\n" +
		"To: " + recipient + "\r\n" +
		"Subject: " + subject + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n" +
		"\r\n" + text + "\r\n")
	if err := smtp.SendMail(mailer.address, auth, mailer.from, []string{recipient}, message); err != nil {
		return fmt.Errorf("send SMTP message: %w", err)
	}
	return nil
}
