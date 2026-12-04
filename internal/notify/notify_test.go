package notify

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/alert"
	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/audit"
	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/mailer"
	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/pki"
)

type captureSender struct {
	message mailer.Message
	calls   int
	err     error
}

func (c *captureSender) Send(_ context.Context, msg mailer.Message) error {
	c.calls++
	c.message = msg
	return c.err
}

func testRecord(raw string) *audit.Record {
	now := time.Date(2026, 12, 4, 15, 4, 5, 0, time.FixedZone("EET", 2*3600))
	event, _ := alert.Parse(raw, now)
	return &audit.Record{
		IncidentID:  "INC-20261204-150405-001-4920",
		Timestamp:   now,
		RemoteAddr:  "127.0.0.1:58432",
		TLSVersion:  "TLS 1.3",
		CipherSuite: "TLS_AES_128_GCM_SHA256",
		Identity: pki.Identity{
			CommonName:        "dispatcher-agent-01",
			SerialNumber:      "49:20:48:A1",
			Issuer:            "CN=MyRootCA",
			NotBefore:         now.Add(-24 * time.Hour),
			NotAfter:          now.Add(340 * 24 * time.Hour),
			FingerprintSHA256: "AA:BB:CC",
		},
		Alert:        event,
		MailStatus:   "SENT",
		CertDaysLeft: 340,
	}
}

func TestNotifyBuildsMail(t *testing.T) {
	sender := &captureSender{}
	n := &Notifier{
		Sender:     sender,
		Recipients: []string{"duty-engineer@internal.net", "ops@internal.net"},
		SMTPAddr:   "127.0.0.1:1025",
	}

	rec := testRecord("CRITICAL_ERROR: Database connection timeout on node-04")
	if err := n.Notify(context.Background(), rec); err != nil {
		t.Fatalf("Notify() error = %v", err)
	}
	if sender.calls != 1 {
		t.Fatalf("calls = %d", sender.calls)
	}
	if len(sender.message.To) != 2 {
		t.Errorf("To = %v", sender.message.To)
	}
	if !strings.Contains(sender.message.Subject, "CRITICAL") ||
		!strings.Contains(sender.message.Subject, "dispatcher-agent-01") {
		t.Errorf("Subject = %q", sender.message.Subject)
	}
	if sender.message.AttachmentName != "incident_report.log" {
		t.Errorf("AttachmentName = %q", sender.message.AttachmentName)
	}
	if !strings.Contains(string(sender.message.Attachment), "INC-20261204-150405-001-4920") {
		t.Errorf("у вкладенні немає ідентифікатора інциденту")
	}
	for _, want := range []string{
		"dispatcher-agent-01",
		"49:20:48:A1",
		"127.0.0.1:58432",
		"TLS 1.3",
		"Database connection timeout on node-04",
		"incident_report.log",
	} {
		if !strings.Contains(sender.message.HTML, want) {
			t.Errorf("в HTML немає %q", want)
		}
	}
}

func TestNotifyEscapesHTML(t *testing.T) {
	sender := &captureSender{}
	n := &Notifier{Sender: sender, Recipients: []string{"a@b.c"}}
	rec := testRecord("CRITICAL_ERROR: <script>alert('xss')</script>")
	if err := n.Notify(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sender.message.HTML, "<script>") {
		t.Error("HTML-тіло містить нерозекранований <script>")
	}
	if !strings.Contains(sender.message.HTML, "&lt;script&gt;") {
		t.Error("очікували екранований текст у HTML")
	}
}

func TestNotifyValidatesDependencies(t *testing.T) {
	rec := testRecord("CRITICAL_ERROR: failure")
	if err := (&Notifier{}).Notify(context.Background(), rec); err == nil {
		t.Error("очікували помилку без Sender")
	}
	n := &Notifier{Sender: &captureSender{}}
	if err := n.Notify(context.Background(), rec); err == nil {
		t.Error("очікували помилку без отримувачів")
	}
	if err := n.Notify(context.Background(), nil); err == nil {
		t.Error("очікували помилку для nil-запису")
	}
}
