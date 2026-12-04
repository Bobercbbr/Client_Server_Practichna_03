// Package alert розбирає текстове повідомлення про інцидент, яке
// mTLS-клієнт надсилає шлюзу.
package alert

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// MaxLength обмежує розмір одного алерту, щоб клієнт не міг
// виснажити пам'ять сервера нескінченним рядком.
const MaxLength = 4096

// Alert - нормалізоване подання повідомлення.
type Alert struct {
	Raw        string    `json:"raw"`
	Code       string    `json:"code,omitempty"`
	Severity   string    `json:"severity"`
	Body       string    `json:"body"`
	ReceivedAt time.Time `json:"received_at"`
}

// Parse виділяє код події (наприклад, CRITICAL_ERROR) та визначає
// рівень критичності. Порожній рядок і задовгі повідомлення відхиляються.
func Parse(raw string, now time.Time) (Alert, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Alert{}, errors.New("порожнє повідомлення про інцидент")
	}
	if len(trimmed) > MaxLength {
		return Alert{}, fmt.Errorf("повідомлення задовге: %d байт (максимум %d)", len(trimmed), MaxLength)
	}

	code, body := "", trimmed
	if idx := strings.Index(trimmed, ":"); idx > 0 {
		prefix := trimmed[:idx]
		if isCode(prefix) {
			code = prefix
			body = strings.TrimSpace(trimmed[idx+1:])
			if body == "" {
				body = trimmed
			}
		}
	}

	return Alert{
		Raw:        trimmed,
		Code:       code,
		Severity:   classify(code, trimmed),
		Body:       body,
		ReceivedAt: now,
	}, nil
}

func isCode(s string) bool {
	if s == "" || len(s) > 40 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '_' || r == '-':
		default:
			return false
		}
	}
	return true
}

func classify(code, raw string) string {
	upper := strings.ToUpper(code + " " + raw)
	switch {
	case strings.Contains(upper, "CRITICAL"), strings.Contains(upper, "FATAL"):
		return "CRITICAL"
	case strings.Contains(upper, "ERROR"):
		return "ERROR"
	case strings.Contains(upper, "WARN"):
		return "WARNING"
	default:
		return "INFO"
	}
}

// SeverityLabel повертає український підпис для листа та журналу.
func (a Alert) SeverityLabel() string {
	switch a.Severity {
	case "CRITICAL":
		return "КРИТИЧНА АВАРІЯ"
	case "ERROR":
		return "ПОМИЛКА"
	case "WARNING":
		return "ПОПЕРЕДЖЕННЯ"
	default:
		return "ІНФОРМАЦІЯ"
	}
}

// ShortSubject повертає стислу тему для заголовка Subject.
func (a Alert) ShortSubject() string {
	if a.Code != "" {
		return a.Code
	}
	if len(a.Body) > 60 {
		return a.Body[:57] + "..."
	}
	return a.Body
}
