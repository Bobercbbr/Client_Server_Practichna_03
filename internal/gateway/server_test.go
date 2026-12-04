package gateway_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/audit"
	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/gateway"
	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/testcert"
)

type fakeNotifier struct {
	mu      sync.Mutex
	records []*audit.Record
	err     error
}

func (f *fakeNotifier) Notify(_ context.Context, rec *audit.Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records = append(f.records, rec)
	return f.err
}

func (f *fakeNotifier) last() *audit.Record {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.records) == 0 {
		return nil
	}
	return f.records[len(f.records)-1]
}

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type harness struct {
	bundle   *testcert.Bundle
	store    *audit.Store
	logs     *safeBuffer
	notifier *fakeNotifier
	addr     string
}

func startHarness(t *testing.T, notifier *fakeNotifier) *harness {
	t.Helper()

	bundle, err := testcert.New(t.TempDir())
	if err != nil {
		t.Fatalf("testcert.New() error = %v", err)
	}
	store, err := audit.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("audit.NewStore() error = %v", err)
	}
	logs := &safeBuffer{}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{bundle.ServerCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    bundle.CAPool,
		MinVersion:   tls.VersionTLS12,
	}
	srv, err := gateway.New(gateway.Config{
		TLS:              tlsConfig,
		Store:            store,
		Notifier:         notifier,
		Logger:           log.New(logs, "", 0),
		ReadTimeout:      3 * time.Second,
		WriteTimeout:     3 * time.Second,
		HandshakeTimeout: 3 * time.Second,
		DispatchTimeout:  3 * time.Second,
	})
	if err != nil {
		t.Fatalf("gateway.New() error = %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, listener) }()

	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve() error = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("сервер не зупинився за 5 секунд")
		}
	})

	return &harness{
		bundle:   bundle,
		store:    store,
		logs:     logs,
		notifier: notifier,
		addr:     listener.Addr().String(),
	}
}

func (h *harness) dial(cert *tls.Certificate) (*tls.Conn, error) {
	cfg := &tls.Config{
		RootCAs:    h.bundle.CAPool,
		ServerName: "localhost",
		MinVersion: tls.VersionTLS12,
	}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	return tls.DialWithDialer(dialer, "tcp", h.addr, cfg)
}

func TestAuthorizedClientGetsAckAndAudit(t *testing.T) {
	notifier := &fakeNotifier{}
	h := startHarness(t, notifier)

	conn, err := h.dial(&h.bundle.ClientCert)
	if err != nil {
		t.Fatalf("авторизоване підключення не вдалося: %v", err)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if state.Version < tls.VersionTLS12 {
		t.Errorf("TLS version = %x", state.Version)
	}

	message := "CRITICAL_ERROR: Database connection timeout on node-04"
	if _, err := io.WriteString(conn, message+"\n"); err != nil {
		t.Fatalf("відправка алерту: %v", err)
	}
	ack, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("читання підтвердження: %v", err)
	}
	ack = strings.TrimSpace(ack)
	if !strings.Contains(ack, gateway.AckVerified) {
		t.Errorf("ack = %q, очікували %q", ack, gateway.AckVerified)
	}
	if !strings.Contains(ack, "ALERT PROCESSED AND DISPATCHED") {
		t.Errorf("ack = %q, очікували підтвердження відправки", ack)
	}

	rec := notifier.last()
	if rec == nil {
		t.Fatal("notifier не отримав запис")
	}
	if rec.Identity.CommonName != "dispatcher-agent-01" {
		t.Errorf("CN = %q", rec.Identity.CommonName)
	}
	if rec.Alert.Raw != message {
		t.Errorf("Alert.Raw = %q", rec.Alert.Raw)
	}
	if rec.MailStatus != "SENT" {
		t.Errorf("MailStatus = %q", rec.MailStatus)
	}
	if rec.TLSVersion == "" || rec.CipherSuite == "" {
		t.Errorf("неповні дані транспорту: %+v", rec)
	}

	matches, err := filepath.Glob(filepath.Join(h.store.Dir(), "INC-*.log"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("звітів у аудиті: %d (err = %v)", len(matches), err)
	}
	report, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(report), "dispatcher-agent-01") {
		t.Error("у звіті немає CN клієнта")
	}
	jsonl, err := os.ReadFile(filepath.Join(h.store.Dir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(jsonl), `"mail_status":"SENT"`) {
		t.Errorf("audit.jsonl = %s", jsonl)
	}

	logs := h.logs.String()
	for _, want := range []string{"[АУДИТ ZERO TRUST]", "Клієнт верифікований", "[SMTP] ✅", "[ВІДПОВІДЬ]"} {
		if !strings.Contains(logs, want) {
			t.Errorf("у журналі сервера немає %q:\n%s", want, logs)
		}
	}
}

func TestNotifierFailureIsReported(t *testing.T) {
	notifier := &fakeNotifier{err: io.ErrUnexpectedEOF}
	h := startHarness(t, notifier)

	conn, err := h.dial(&h.bundle.ClientCert)
	if err != nil {
		t.Fatalf("підключення не вдалося: %v", err)
	}
	defer conn.Close()

	if _, err := io.WriteString(conn, "CRITICAL_ERROR: SMTP down\n"); err != nil {
		t.Fatal(err)
	}
	ack, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ack, "ALERT DISPATCH FAILED") {
		t.Errorf("ack = %q", ack)
	}

	rec := notifier.last()
	if rec == nil || rec.MailStatus != "FAILED" {
		t.Errorf("rec = %+v", rec)
	}
	if !strings.Contains(h.logs.String(), "[SMTP] ❌") {
		t.Error("у журналі немає повідомлення про помилку SMTP")
	}
	jsonl, err := os.ReadFile(filepath.Join(h.store.Dir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(jsonl), `"mail_status":"FAILED"`) {
		t.Errorf("audit.jsonl = %s", jsonl)
	}
}

func TestClientWithoutCertificateIsRejected(t *testing.T) {
	h := startHarness(t, &fakeNotifier{})
	err := attemptUnauthorized(h, nil)
	if err == nil {
		t.Fatal("сервер прийняв клієнта без сертифіката")
	}
	if !waitForLog(h, "[ВІДХИЛЕНО]") {
		t.Errorf("немає запису про відхилення:\n%s", h.logs.String())
	}
}

func TestClientFromRogueCAIsRejected(t *testing.T) {
	h := startHarness(t, &fakeNotifier{})
	err := attemptUnauthorized(h, &h.bundle.RogueCert)
	if err == nil {
		t.Fatal("сервер прийняв клієнта зі стороннім CA")
	}
	if !waitForLog(h, "[ВІДХИЛЕНО]") {
		t.Errorf("немає запису про відхилення:\n%s", h.logs.String())
	}
}

func TestServerRejectsInvalidConfig(t *testing.T) {
	base := gateway.Config{Notifier: &fakeNotifier{}}
	if _, err := gateway.New(base); err == nil {
		t.Error("очікували помилку без TLS")
	}
	base.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert}
	if _, err := gateway.New(base); err == nil {
		t.Error("очікували помилку без сховища аудиту")
	}
}

func attemptUnauthorized(h *harness, cert *tls.Certificate) error {
	conn, err := h.dial(cert)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "CRITICAL_ERROR: unauthorized probe\n"); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = bufio.NewReader(conn).ReadString('\n')
	return err
}

func waitForLog(h *harness, needle string) bool {
	for i := 0; i < 40; i++ {
		if strings.Contains(h.logs.String(), needle) {
			return true
		}
		time.Sleep(25 * time.Millisecond)
	}
	return false
}
