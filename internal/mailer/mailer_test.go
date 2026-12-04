package mailer

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

func TestBuildMessageStructure(t *testing.T) {
	cfg := Config{From: "gateway@internal.net", Mode: ModePlain}
	msg := Message{
		To:             []string{"duty-engineer@internal.net", "ops@internal.net"},
		Subject:        "Критична аварія · node-04",
		HTML:           "<html><body><h1>Аварія</h1></body></html>",
		AttachmentName: "incident_report.log",
		Attachment:     []byte("INCIDENT REPORT\r\nnode-04\r\n"),
	}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

	raw, err := buildMessage(cfg, msg, now)
	if err != nil {
		t.Fatalf("buildMessage() error = %v", err)
	}
	if bytes.Contains(bytes.ReplaceAll(raw, []byte("\r\n"), []byte{}), []byte("\n")) {
		t.Error("у MIME-повідомленні є рядки з LF без CR")
	}

	parsed, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("mail.ReadMessage() error = %v", err)
	}
	if got := parsed.Header.Get("To"); got != "duty-engineer@internal.net, ops@internal.net" {
		t.Errorf("To = %q", got)
	}
	decoder := new(mime.WordDecoder)
	subject, err := decoder.DecodeHeader(parsed.Header.Get("Subject"))
	if err != nil {
		t.Fatalf("декодування Subject: %v", err)
	}
	if subject != msg.Subject {
		t.Errorf("Subject = %q, очікували %q", subject, msg.Subject)
	}

	mediaType, params, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
	if err != nil {
		t.Fatalf("ParseMediaType() error = %v", err)
	}
	if mediaType != "multipart/mixed" {
		t.Errorf("Content-Type = %q", mediaType)
	}

	reader := multipart.NewReader(parsed.Body, params["boundary"])
	html, err := readPart(reader)
	if err != nil {
		t.Fatalf("читання HTML-частини: %v", err)
	}
	htmlMediaType, _, err := mime.ParseMediaType(html.contentType)
	if err != nil {
		t.Fatalf("HTML Content-Type: %v", err)
	}
	if htmlMediaType != "text/html" {
		t.Errorf("перша частина Content-Type = %q", html.contentType)
	}
	if html.body != msg.HTML {
		t.Errorf("HTML-тіло = %q", html.body)
	}

	attachment, err := readPart(reader)
	if err != nil {
		t.Fatalf("читання вкладення: %v", err)
	}
	attachmentMediaType, _, err := mime.ParseMediaType(attachment.contentType)
	if err != nil {
		t.Fatalf("Attachment Content-Type: %v", err)
	}
	if attachmentMediaType != "application/octet-stream" {
		t.Errorf("вкладення Content-Type = %q", attachment.contentType)
	}
	if attachment.filename != "incident_report.log" {
		t.Errorf("filename = %q", attachment.filename)
	}
	if attachment.body != string(msg.Attachment) {
		t.Errorf("вкладення = %q", attachment.body)
	}

	if _, err := reader.NextPart(); err != io.EOF {
		t.Errorf("очікували EOF після двох частин, отримали %v", err)
	}
}

type decodedPart struct {
	contentType string
	filename    string
	body        string
}

func readPart(reader *multipart.Reader) (decodedPart, error) {
	part, err := reader.NextPart()
	if err != nil {
		return decodedPart{}, err
	}
	defer part.Close()

	out := decodedPart{contentType: part.Header.Get("Content-Type")}
	if _, params, err := mime.ParseMediaType(part.Header.Get("Content-Disposition")); err == nil {
		out.filename = params["filename"]
	}
	var body bytes.Buffer
	if strings.EqualFold(part.Header.Get("Content-Transfer-Encoding"), "base64") {
		if _, err := io.Copy(&body, base64.NewDecoder(base64.StdEncoding, part)); err != nil {
			return decodedPart{}, err
		}
	} else {
		if _, err := io.Copy(&body, part); err != nil {
			return decodedPart{}, err
		}
	}
	out.body = body.String()
	return out, nil
}

func TestSendToLocalSMTP(t *testing.T) {
	addr, messages := startSMTPSink(t)
	m, err := New(Config{
		Addr:    addr,
		From:    "gateway@internal.net",
		Mode:    ModePlain,
		Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	msg := Message{
		To:             []string{"duty-engineer@internal.net"},
		Subject:        "Тестове сповіщення",
		HTML:           "<p>Аварія на node-04</p>",
		AttachmentName: "incident_report.log",
		Attachment:     []byte("report body"),
	}
	if err := m.Send(context.Background(), msg); err != nil {
		t.Fatalf("Send() error = %v", err)
	}

	select {
	case raw := <-messages:
		parsed, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("mail.ReadMessage() error = %v", err)
		}
		if got := parsed.Header.Get("From"); got != "gateway@internal.net" {
			t.Errorf("From = %q", got)
		}
		if got := strings.TrimSpace(parsed.Header.Get("MIME-Version")); got != "1.0" {
			t.Errorf("MIME-Version = %q", got)
		}
		body, err := io.ReadAll(parsed.Body)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(body, []byte("boundary")) && !bytes.Contains(body, []byte("SecureAlert")) {
			t.Errorf("у тілі немає MIME boundary: %s", string(body[:min(200, len(body))]))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SMTP-сервер не отримав повідомлення")
	}
}

func TestSendValidatesInput(t *testing.T) {
	m, err := New(Config{Addr: "127.0.0.1:1", From: "a@b.c", Mode: ModePlain})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Send(context.Background(), Message{Subject: "x", HTML: "y"}); err == nil {
		t.Error("очікували помилку без отримувачів")
	}
	if err := m.Send(context.Background(), Message{To: []string{"a@b.c"}, HTML: "y"}); err == nil {
		t.Error("очікували помилку без теми")
	}
}

func TestNewValidatesConfig(t *testing.T) {
	if _, err := New(Config{From: "a@b.c"}); err == nil {
		t.Error("очікували помилку без адреси SMTP")
	}
	if _, err := New(Config{Addr: "localhost:1025"}); err == nil {
		t.Error("очікували помилку без відправника")
	}
	if _, err := New(Config{Addr: "localhost:1025", From: "a@b.c", Mode: "ssl"}); err == nil {
		t.Error("очікували помилку для невідомого режиму")
	}
}

func startSMTPSink(t *testing.T) (string, <-chan []byte) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	messages := make(chan []byte, 4)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveSink(conn, messages)
		}
	}()
	t.Cleanup(func() { listener.Close() })
	return listener.Addr().String(), messages
}

func serveSink(conn net.Conn, messages chan<- []byte) {
	defer conn.Close()
	reader := textproto.NewReader(bufio.NewReader(conn))
	fmt.Fprint(conn, "220 test ESMTP\r\n")
	for {
		line, err := reader.ReadLine()
		if err != nil {
			return
		}
		command := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(command, "EHLO"), strings.HasPrefix(command, "HELO"):
			fmt.Fprint(conn, "250-test\r\n250 8BITMIME\r\n")
		case strings.HasPrefix(command, "MAIL FROM"), strings.HasPrefix(command, "RCPT TO"):
			fmt.Fprint(conn, "250 OK\r\n")
		case strings.HasPrefix(command, "DATA"):
			fmt.Fprint(conn, "354 End data with <CR><LF>.<CR><LF>\r\n")
			data, err := reader.ReadDotBytes()
			if err != nil {
				return
			}
			select {
			case messages <- data:
			default:
			}
			fmt.Fprint(conn, "250 OK\r\n")
		case strings.HasPrefix(command, "QUIT"):
			fmt.Fprint(conn, "221 Bye\r\n")
			return
		default:
			fmt.Fprint(conn, "250 OK\r\n")
		}
	}
}
