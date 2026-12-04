// Package audit зберігає незмінний слід кожної події: текстовий звіт
// для вкладення в лист і JSONL-журнал для машинного аудиту.
package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/alert"
	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/pki"
)

// Record описує одну автентифіковану подію.
type Record struct {
	IncidentID   string       `json:"incident_id"`
	Timestamp    time.Time    `json:"timestamp"`
	RemoteAddr   string       `json:"remote_addr"`
	TLSVersion   string       `json:"tls_version"`
	CipherSuite  string       `json:"cipher_suite"`
	Identity     pki.Identity `json:"identity"`
	Alert        alert.Alert  `json:"alert"`
	MailStatus   string       `json:"mail_status"`
	MailError    string       `json:"mail_error,omitempty"`
	ReportFile   string       `json:"report_file,omitempty"`
	CertDaysLeft int          `json:"cert_days_left"`
}

// Store пише звіти у директорію та дописує рядки в audit.jsonl.
type Store struct {
	dir string
	mu  sync.Mutex
}

// NewStore створює директорію аудиту, якщо її ще немає.
func NewStore(dir string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("не вказано директорію аудиту")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("створення директорії аудиту %q: %w", dir, err)
	}
	return &Store{dir: dir}, nil
}

// Dir повертає шлях до директорії аудиту.
func (s *Store) Dir() string { return s.dir }

// Save записує окремий звіт <IncidentID>.log і дописує подію в audit.jsonl.
// Обидва записи робляться під одним м'ютексом, тому JSONL не рветься
// навіть за кількох одночасних клієнтів.
func (s *Store) Save(rec *Record) (string, error) {
	if rec.IncidentID == "" {
		return "", fmt.Errorf("порожній ідентифікатор інциденту")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	reportPath := filepath.Join(s.dir, rec.IncidentID+".log")
	if err := os.WriteFile(reportPath, rec.Report(), 0o644); err != nil {
		return "", fmt.Errorf("запис звіту %q: %w", reportPath, err)
	}
	rec.ReportFile = reportPath

	line, err := json.Marshal(rec)
	if err != nil {
		return reportPath, fmt.Errorf("серіалізація аудиту: %w", err)
	}
	line = append(line, '\n')

	f, err := os.OpenFile(filepath.Join(s.dir, "audit.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return reportPath, fmt.Errorf("відкриття audit.jsonl: %w", err)
	}
	defer f.Close()
	if _, err := f.Write(line); err != nil {
		return reportPath, fmt.Errorf("запис audit.jsonl: %w", err)
	}
	return reportPath, nil
}

// Report формує текстовий звіт, який додається до листа як
// incident_report.log і зберігається в директорії аудиту.
func (r Record) Report() []byte {
	var b strings.Builder
	line := strings.Repeat("=", 72)

	fmt.Fprintf(&b, "SECURE ALERT GATEWAY - INCIDENT REPORT\r\n")
	fmt.Fprintf(&b, "%s\r\n", line)
	fmt.Fprintf(&b, "Incident ID   : %s\r\n", r.IncidentID)
	fmt.Fprintf(&b, "Registered at : %s\r\n", r.Timestamp.Format(time.RFC3339))
	fmt.Fprintf(&b, "Severity      : %s (%s)\r\n", r.Alert.Severity, r.Alert.SeverityLabel())
	fmt.Fprintf(&b, "Alert code    : %s\r\n", valueOrDash(r.Alert.Code))
	fmt.Fprintf(&b, "Message       : %s\r\n", r.Alert.Raw)
	fmt.Fprintf(&b, "\r\n")
	fmt.Fprintf(&b, "ZERO TRUST IDENTITY\r\n")
	fmt.Fprintf(&b, "%s\r\n", strings.Repeat("-", 72))
	fmt.Fprintf(&b, "Common Name   : %s\r\n", r.Identity.CommonName)
	fmt.Fprintf(&b, "Organization  : %s\r\n", valueOrDash(strings.Join(r.Identity.Organization, ", ")))
	fmt.Fprintf(&b, "Serial number : %s\r\n", r.Identity.SerialNumber)
	fmt.Fprintf(&b, "Issuer        : %s\r\n", r.Identity.Issuer)
	fmt.Fprintf(&b, "Valid from    : %s\r\n", r.Identity.NotBefore.Format(time.RFC3339))
	fmt.Fprintf(&b, "Valid until   : %s (%d days left)\r\n", r.Identity.NotAfter.Format(time.RFC3339), r.CertDaysLeft)
	fmt.Fprintf(&b, "SHA-256       : %s\r\n", r.Identity.FingerprintSHA256)
	fmt.Fprintf(&b, "Remote addr   : %s\r\n", r.RemoteAddr)
	fmt.Fprintf(&b, "Transport     : %s / %s\r\n", r.TLSVersion, r.CipherSuite)
	fmt.Fprintf(&b, "\r\n")
	fmt.Fprintf(&b, "DELIVERY\r\n")
	fmt.Fprintf(&b, "%s\r\n", strings.Repeat("-", 72))
	fmt.Fprintf(&b, "SMTP status   : %s\r\n", valueOrDash(r.MailStatus))
	if r.MailError != "" {
		fmt.Fprintf(&b, "SMTP error    : %s\r\n", r.MailError)
	}
	fmt.Fprintf(&b, "\r\n")
	fmt.Fprintf(&b, "ACTION REQUIRED\r\n")
	fmt.Fprintf(&b, "%s\r\n", strings.Repeat("-", 72))
	fmt.Fprintf(&b, "1. Перевірити стан вузла, вказаного в повідомленні.\r\n")
	fmt.Fprintf(&b, "2. Звірити серійний номер сертифіката з реєстром пристроїв.\r\n")
	fmt.Fprintf(&b, "3. Зафіксувати результат усунення в журналі чергового інженера.\r\n")
	return []byte(b.String())
}

func valueOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
