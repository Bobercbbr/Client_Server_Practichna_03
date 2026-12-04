// Package notify перетворює аудит-запис на лист: тему, HTML-тіло
// та вкладений звіт incident_report.log.
package notify

import (
	"bytes"
	"context"
	"fmt"
	"html/template"
	"strings"
	"time"

	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/audit"
	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/mailer"
)

// Sender - мінімальний інтерфейс поштового транспорту. Завдяки йому
// шлюз не залежить від конкретної реалізації SMTP.
type Sender interface {
	Send(ctx context.Context, msg mailer.Message) error
}

// Notifier формує та відправляє сповіщення черговому інженеру.
type Notifier struct {
	Sender     Sender
	Recipients []string
	SMTPAddr   string
}

// Notify збирає MIME-лист і передає його Sender-у.
func (n *Notifier) Notify(ctx context.Context, rec *audit.Record) error {
	if n == nil || n.Sender == nil {
		return fmt.Errorf("поштовий транспорт не налаштований")
	}
	if len(n.Recipients) == 0 {
		return fmt.Errorf("не вказано отримувачів сповіщення")
	}

	body, err := renderHTML(rec, n.SMTPAddr)
	if err != nil {
		return fmt.Errorf("формування HTML-листа: %w", err)
	}

	subject := fmt.Sprintf(
		"[%s] %s: %s · %s",
		rec.Alert.Severity,
		rec.Alert.SeverityLabel(),
		rec.Alert.ShortSubject(),
		rec.Identity.CommonName,
	)

	return n.Sender.Send(ctx, mailer.Message{
		To:             n.Recipients,
		Subject:        subject,
		HTML:           body,
		AttachmentName: "incident_report.log",
		Attachment:     rec.Report(),
	})
}

type emailData struct {
	Record        *audit.Record
	SeverityLabel string
	SeverityColor string
	Tone          string
	DaysLeft      int
	GeneratedAt   string
	SMTPAddr      string
}

var emailTemplate = template.Must(template.New("alert").Parse(`<!DOCTYPE html>
<html lang="uk">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{{.SeverityLabel}}</title>
</head>
<body style="margin:0;padding:0;background:#eef2f7;font-family:'Segoe UI',Arial,sans-serif;color:#0f172a;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#eef2f7;padding:24px 12px;">
<tr><td align="center">
<table role="presentation" width="640" cellpadding="0" cellspacing="0" border="0" style="width:640px;max-width:100%;background:#ffffff;border-radius:12px;overflow:hidden;border:1px solid #dbe3ee;">
<tr><td style="background:{{.SeverityColor}};padding:24px 32px;color:#ffffff;">
<div style="font-size:12px;letter-spacing:2px;text-transform:uppercase;opacity:.85;">Secure Alert Gateway · Zero Trust</div>
<h1 style="margin:8px 0 0;font-size:26px;line-height:1.2;font-weight:700;">&#9888; {{.SeverityLabel}}</h1>
<div style="margin-top:6px;font-size:14px;opacity:.9;">Інцидент {{.Record.IncidentID}}</div>
</td></tr>
<tr><td style="padding:28px 32px 8px;">
<p style="margin:0 0 18px;font-size:15px;line-height:1.55;color:#334155;">
Шлюз критичних сповіщень прийняв повідомлення від клієнта, чий сертифікат успішно перевірено
спільним кореневим CA. Нижче наведено дані події та результати аудиту ідентичності.
</p>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;font-size:14px;">
<tr>
<td style="padding:9px 12px;background:#f8fafc;border:1px solid #e2e8f0;color:#64748b;width:38%;">Час реєстрації</td>
<td style="padding:9px 12px;border:1px solid #e2e8f0;">{{.Record.Timestamp.Format "02.01.2006 15:04:05 MST"}}</td>
</tr>
<tr>
<td style="padding:9px 12px;background:#f8fafc;border:1px solid #e2e8f0;color:#64748b;">Код події</td>
<td style="padding:9px 12px;border:1px solid #e2e8f0;font-weight:600;">{{if .Record.Alert.Code}}{{.Record.Alert.Code}}{{else}}—{{end}}</td>
</tr>
<tr>
<td style="padding:9px 12px;background:#f8fafc;border:1px solid #e2e8f0;color:#64748b;">Джерело (CN)</td>
<td style="padding:9px 12px;border:1px solid #e2e8f0;"><strong>{{.Record.Identity.CommonName}}</strong></td>
</tr>
<tr>
<td style="padding:9px 12px;background:#f8fafc;border:1px solid #e2e8f0;color:#64748b;">Серійний номер</td>
<td style="padding:9px 12px;border:1px solid #e2e8f0;font-family:'Consolas','Courier New',monospace;font-size:12px;">{{.Record.Identity.SerialNumber}}</td>
</tr>
<tr>
<td style="padding:9px 12px;background:#f8fafc;border:1px solid #e2e8f0;color:#64748b;">Дійсний до</td>
<td style="padding:9px 12px;border:1px solid #e2e8f0;">{{.Record.Identity.NotAfter.Format "02.01.2006"}} (залишилось {{.DaysLeft}} дн.)</td>
</tr>
<tr>
<td style="padding:9px 12px;background:#f8fafc;border:1px solid #e2e8f0;color:#64748b;">Віддалена адреса</td>
<td style="padding:9px 12px;border:1px solid #e2e8f0;font-family:'Consolas','Courier New',monospace;font-size:13px;">{{.Record.RemoteAddr}}</td>
</tr>
<tr>
<td style="padding:9px 12px;background:#f8fafc;border:1px solid #e2e8f0;color:#64748b;">Транспорт</td>
<td style="padding:9px 12px;border:1px solid #e2e8f0;">{{.Record.TLSVersion}} · {{.Record.CipherSuite}}</td>
</tr>
<tr>
<td style="padding:9px 12px;background:#f8fafc;border:1px solid #e2e8f0;color:#64748b;">SHA-256 сертифіката</td>
<td style="padding:9px 12px;border:1px solid #e2e8f0;font-family:'Consolas','Courier New',monospace;font-size:11px;word-break:break-all;">{{.Record.Identity.FingerprintSHA256}}</td>
</tr>
</table>
</td></tr>
<tr><td style="padding:8px 32px 4px;">
<h2 style="margin:18px 0 8px;font-size:15px;color:{{.SeverityColor}};">Повідомлення про інцидент</h2>
<div style="padding:14px 16px;background:#fff5f5;border-left:4px solid {{.SeverityColor}};border-radius:0 6px 6px 0;
font-family:'Consolas','Courier New',monospace;font-size:13px;line-height:1.6;color:#7f1d1d;word-break:break-word;">
{{.Record.Alert.Raw}}
</div>
</td></tr>
<tr><td style="padding:18px 32px 28px;">
<div style="padding:14px 16px;background:#f0fdf4;border:1px solid #bbf7d0;border-radius:8px;font-size:13px;color:#166534;line-height:1.5;">
<strong>&#128206; Вкладений звіт:</strong> incident_report.log<br>
Повний текст аудиту події збережено також на шлюзі. Відкрийте вкладення, щоб побачити
серійний номер, відбиток сертифіката та рекомендації черговому інженеру.
</div>
</td></tr>
<tr><td style="padding:16px 32px;background:#f8fafc;border-top:1px solid #e2e8f0;font-size:11px;color:#64748b;line-height:1.6;">
Лист сформовано автоматично о {{.GeneratedAt}}. Відправник: Secure Alert Gateway ({{.SMTPAddr}}).<br>
Не відповідайте на цей лист: адреса існує лише для службових сповіщень.
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>`))

func renderHTML(rec *audit.Record, smtpAddr string) (string, error) {
	if rec == nil {
		return "", fmt.Errorf("порожній запис аудиту")
	}
	data := emailData{
		Record:        rec,
		SeverityLabel: rec.Alert.SeverityLabel(),
		SeverityColor: severityColor(rec.Alert.Severity),
		DaysLeft:      rec.CertDaysLeft,
		GeneratedAt:   rec.Timestamp.Format(time.RFC3339),
		SMTPAddr:      smtpAddr,
	}
	if data.DaysLeft < 0 {
		data.DaysLeft = 0
	}
	var buf bytes.Buffer
	if err := emailTemplate.Execute(&buf, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func severityColor(severity string) string {
	switch strings.ToUpper(severity) {
	case "CRITICAL":
		return "#b91c1c"
	case "ERROR":
		return "#c2410c"
	case "WARNING":
		return "#a16207"
	default:
		return "#1d4ed8"
	}
}
