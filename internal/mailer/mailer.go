// Package mailer формує MIME-повідомлення (HTML + вкладення) та
// доставляє його SMTP-серверу. Підтримуються три режими з'єднання:
// звичайний SMTP для локальних емуляторів, STARTTLS і неявний TLS.
package mailer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"strings"
	"time"
)

// Mode - спосіб захисту SMTP-з'єднання.
type Mode string

const (
	// ModePlain - відкритий SMTP (Mailpit/MailHog на 127.0.0.1).
	ModePlain Mode = "plain"
	// ModeSTARTTLS - підвищення до TLS командою STARTTLS (порт 587).
	ModeSTARTTLS Mode = "starttls"
	// ModeTLS - неявний TLS із першого байта (SMTPS, порт 465).
	ModeTLS Mode = "tls"
)

// Config описує підключення до SMTP-сервера.
type Config struct {
	Addr       string
	From       string
	Mode       Mode
	Username   string
	Password   string
	ServerName string
	RootCAs    *x509.CertPool
	Timeout    time.Duration
}

// Message - готовий до відправки лист.
type Message struct {
	To             []string
	Subject        string
	HTML           string
	AttachmentName string
	Attachment     []byte
}

// Mailer відправляє листи із заданою конфігурацією.
type Mailer struct {
	cfg Config
}

// New перевіряє конфігурацію та створює Mailer.
func New(cfg Config) (*Mailer, error) {
	if strings.TrimSpace(cfg.Addr) == "" {
		return nil, errors.New("не вказано адресу SMTP-сервера")
	}
	if strings.TrimSpace(cfg.From) == "" {
		return nil, errors.New("не вказано адресу відправника")
	}
	switch cfg.Mode {
	case ModePlain, ModeSTARTTLS, ModeTLS:
	case "":
		cfg.Mode = ModePlain
	default:
		return nil, fmt.Errorf("невідомий режим SMTP %q (очікується plain, starttls або tls)", cfg.Mode)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	return &Mailer{cfg: cfg}, nil
}

// Send формує MIME-повідомлення та передає його SMTP-серверу.
func (m *Mailer) Send(ctx context.Context, msg Message) error {
	if len(msg.To) == 0 {
		return errors.New("не вказано жодного отримувача")
	}
	if strings.TrimSpace(msg.Subject) == "" {
		return errors.New("порожня тема листа")
	}

	payload, err := buildMessage(m.cfg, msg, time.Now())
	if err != nil {
		return err
	}

	host, _, err := net.SplitHostPort(m.cfg.Addr)
	if err != nil {
		host = m.cfg.Addr
	}

	deadline := time.Now().Add(m.cfg.Timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}

	dialer := &net.Dialer{Timeout: m.cfg.Timeout}
	var conn net.Conn
	var client *smtp.Client

	switch m.cfg.Mode {
	case ModeTLS:
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: m.tlsConfig(host)}
		conn, err = tlsDialer.DialContext(ctx, "tcp", m.cfg.Addr)
		if err != nil {
			return fmt.Errorf("TLS-підключення до SMTP %s: %w", m.cfg.Addr, err)
		}
		client, err = smtp.NewClient(conn, host)
		if err != nil {
			conn.Close()
			return fmt.Errorf("SMTP-рукостискання з %s: %w", m.cfg.Addr, err)
		}
	default:
		conn, err = dialer.DialContext(ctx, "tcp", m.cfg.Addr)
		if err != nil {
			return fmt.Errorf("підключення до SMTP %s: %w", m.cfg.Addr, err)
		}
		client, err = smtp.NewClient(conn, host)
		if err != nil {
			conn.Close()
			return fmt.Errorf("SMTP-рукостискання з %s: %w", m.cfg.Addr, err)
		}
		if m.cfg.Mode == ModeSTARTTLS {
			if ok, _ := client.Extension("STARTTLS"); !ok {
				client.Close()
				return fmt.Errorf("SMTP-сервер %s не підтримує STARTTLS", m.cfg.Addr)
			}
			if err := client.StartTLS(m.tlsConfig(host)); err != nil {
				client.Close()
				return fmt.Errorf("STARTTLS з %s: %w", m.cfg.Addr, err)
			}
		}
	}
	defer client.Close()

	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("встановлення таймауту SMTP: %w", err)
	}

	if m.cfg.Username != "" {
		if ok, _ := client.Extension("AUTH"); !ok {
			return fmt.Errorf("SMTP-сервер %s не пропонує AUTH", m.cfg.Addr)
		}
		auth := smtp.PlainAuth("", m.cfg.Username, m.cfg.Password, host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("SMTP-автентифікація: %w", err)
		}
	}

	if err := client.Mail(m.cfg.From); err != nil {
		return fmt.Errorf("команда MAIL FROM: %w", err)
	}
	for _, rcpt := range msg.To {
		if err := client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("команда RCPT TO %s: %w", rcpt, err)
		}
	}

	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("команда DATA: %w", err)
	}
	if _, err := writer.Write(payload); err != nil {
		writer.Close()
		return fmt.Errorf("передача тіла листа: %w", err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("завершення DATA: %w", err)
	}
	_ = client.Quit()
	return nil
}

func (m *Mailer) tlsConfig(host string) *tls.Config {
	name := m.cfg.ServerName
	if name == "" {
		name = host
	}
	return &tls.Config{
		ServerName: name,
		RootCAs:    m.cfg.RootCAs,
		MinVersion: tls.VersionTLS12,
	}
}

// buildMessage збирає MIME-лист: HTML-частина та вкладений звіт у Base64.
// Усі рядки завершуються CRLF згідно з RFC 5322.
func buildMessage(cfg Config, msg Message, now time.Time) ([]byte, error) {
	boundary, err := newBoundary()
	if err != nil {
		return nil, fmt.Errorf("генерація MIME boundary: %w", err)
	}

	var b bytes.Buffer
	write := func(s string) { b.WriteString(s) }

	write("From: " + cfg.From + "\r\n")
	write("To: " + strings.Join(msg.To, ", ") + "\r\n")
	write("Subject: " + mime.QEncoding.Encode("UTF-8", msg.Subject) + "\r\n")
	write("Date: " + now.Format(time.RFC1123Z) + "\r\n")
	write("MIME-Version: 1.0\r\n")
	write("Content-Type: multipart/mixed; boundary=\"" + boundary + "\"\r\n")
	write("Content-Language: uk\r\n")
	write("X-Mailer: Secure Alert Gateway 1.0\r\n")
	write("\r\n")

	// Секція 1: HTML-тіло.
	write("--" + boundary + "\r\n")
	write("Content-Type: text/html; charset=UTF-8\r\n")
	write("Content-Transfer-Encoding: base64\r\n")
	write("Content-Disposition: inline\r\n")
	write("\r\n")
	write(base64Lines([]byte(msg.HTML)))
	write("\r\n")

	// Секція 2: вкладений звіт аудиту.
	if msg.AttachmentName != "" && len(msg.Attachment) > 0 {
		write("--" + boundary + "\r\n")
		write("Content-Type: application/octet-stream; name=\"" + msg.AttachmentName + "\"\r\n")
		write("Content-Transfer-Encoding: base64\r\n")
		write("Content-Disposition: attachment; filename=\"" + msg.AttachmentName + "\"\r\n")
		write("\r\n")
		write(base64Lines(msg.Attachment))
		write("\r\n")
	}

	write("--" + boundary + "--\r\n")
	return b.Bytes(), nil
}

func newBoundary() (string, error) {
	raw := make([]byte, 18)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "=_SecureAlert_" + hex.EncodeToString(raw), nil
}

func base64Lines(data []byte) string {
	encoded := base64.StdEncoding.EncodeToString(data)
	var b strings.Builder
	for len(encoded) > 76 {
		b.WriteString(encoded[:76])
		b.WriteString("\r\n")
		encoded = encoded[76:]
	}
	b.WriteString(encoded)
	return b.String()
}
