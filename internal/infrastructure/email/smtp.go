package email

import (
	"fmt"
	"net/smtp"
	"os"
)

type SMTPMailer struct {
	host     string
	port     string
	username string
	password string
	from     string
}

func NewSMTPMailer() *SMTPMailer {
	return &SMTPMailer{
		host:     os.Getenv("SMTP_HOST"),
		port:     os.Getenv("SMTP_PORT"),
		username: os.Getenv("SMTP_USERNAME"),
		password: os.Getenv("SMTP_PASSWORD"),
		from:     os.Getenv("SMTP_FROM"),
	}
}

func (m *SMTPMailer) SendVerificationEmail(to string, token string) error {
	subject := "Verify your email"
	link := fmt.Sprintf("%s/api/auth/verify-email?token=%s",
		os.Getenv("BASE_URL"), token)

	body := fmt.Sprintf(`
        <h2>Verify your email</h2>
        <p>Click the link below to verify your email:</p>
        <a href="%s">Verify Email</a>
        <p>Link expires in 24 hours.</p>
    `, link)

	return m.send(to, subject, body)
}

func (m *SMTPMailer) SendPasswordResetEmail(to string, token string) error {
	subject := "Reset your password"
	link := fmt.Sprintf("%s/reset-password?token=%s",
		os.Getenv("BASE_URL"), token)

	body := fmt.Sprintf(`
        <h2>Reset your password</h2>
        <p>Click the link below to reset your password:</p>
        <a href="%s">Reset Password</a>
        <p>Link expires in 1 hour.</p>
    `, link)

	return m.send(to, subject, body)
}

func (m *SMTPMailer) send(to, subject, body string) error {
	auth := smtp.PlainAuth("", m.username, m.password, m.host)

	msg := fmt.Sprintf(
		"From: %s\r\nTo: %s\r\nSubject: %s\r\nContent-Type: text/html\r\n\r\n%s",
		m.from, to, subject, body,
	)

	return smtp.SendMail(
		fmt.Sprintf("%s:%s", m.host, m.port),
		auth,
		m.from,
		[]string{to},
		[]byte(msg),
	)
}
