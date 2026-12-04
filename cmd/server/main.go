// Command server запускає mTLS-шлюз критичних сповіщень.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/audit"
	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/gateway"
	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/mailer"
	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/notify"
	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/pki"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "ПОМИЛКА:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		listen   = flag.String("listen", "127.0.0.1:8443", "адреса mTLS-слухача")
		certDir  = flag.String("certs", "certs", "директорія з ca.crt, server.crt і server.key")
		smtpAddr = flag.String("smtp", "127.0.0.1:1025", "адреса SMTP-сервера")
		smtpMode = flag.String("smtp-mode", envOr("SMTP_MODE", "plain"), "plain, starttls або tls")
		smtpUser = flag.String("smtp-user", os.Getenv("SMTP_USERNAME"), "ім'я користувача SMTP")
		smtpPass = flag.String("smtp-pass", os.Getenv("SMTP_PASSWORD"), "пароль SMTP")
		from     = flag.String("from", "gateway@internal.net", "адреса відправника")
		to       = flag.String("to", "duty-engineer@internal.net", "отримувачі через кому")
		auditDir = flag.String("audit", "audit", "директорія для звітів аудиту")
		timeout  = flag.Duration("timeout", 10*time.Second, "таймаут мережевих операцій")
		tlsMin   = flag.String("tls-min", "1.3", "мінімальна версія TLS: 1.2 або 1.3")
	)
	flag.Parse()

	logger := log.New(os.Stdout, "", 0)

	minVersion, err := parseTLSVersion(*tlsMin)
	if err != nil {
		return err
	}

	caPath := filepath.Join(*certDir, "ca.crt")
	caPool, caCount, err := pki.LoadCertPool(caPath)
	if err != nil {
		return err
	}
	serverCert, serverLeaf, err := pki.LoadKeyPair(
		filepath.Join(*certDir, "server.crt"),
		filepath.Join(*certDir, "server.key"),
	)
	if err != nil {
		return err
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
		MinVersion:   minVersion,
	}

	store, err := audit.NewStore(*auditDir)
	if err != nil {
		return err
	}

	transport, err := mailer.New(mailer.Config{
		Addr:     *smtpAddr,
		From:     *from,
		Mode:     mailer.Mode(strings.ToLower(*smtpMode)),
		Username: *smtpUser,
		Password: *smtpPass,
		Timeout:  *timeout,
	})
	if err != nil {
		return err
	}

	recipients := splitRecipients(*to)
	if len(recipients) == 0 {
		return errors.New("не вказано жодного отримувача (-to)")
	}

	notifier := &notify.Notifier{
		Sender:     transport,
		Recipients: recipients,
		SMTPAddr:   *smtpAddr,
	}

	gw, err := gateway.New(gateway.Config{
		Addr:             *listen,
		TLS:              tlsConfig,
		Store:            store,
		Notifier:         notifier,
		Logger:           logger,
		ReadTimeout:      *timeout,
		WriteTimeout:     *timeout,
		HandshakeTimeout: *timeout,
		DispatchTimeout:  2 * *timeout,
	})
	if err != nil {
		return err
	}

	fmt.Printf("=== Захищений шлюз критичних сповіщень (mTLS: %s, SMTP Target: %s) ===\n",
		portOf(*listen), portOf(*smtpAddr))
	logger.Printf("[СЕРВЕР] Пул CA завантажено: %s (%d %s)", caPath, caCount, certificateWord(caCount))
	logger.Printf("[СЕРВЕР] Сертифікат шлюзу: CN=%s, дійсний до %s",
		serverLeaf.Subject.CommonName, serverLeaf.NotAfter.Format("2006-01-02"))
	logger.Printf("[СЕРВЕР] Політика mTLS: RequireAndVerifyClientCert, мінімум TLS %s", *tlsMin)
	logger.Printf("[СЕРВЕР] SMTP: %s (%s), отримувач: %s", *smtpAddr, *smtpMode, strings.Join(recipients, ", "))
	logger.Printf("[СЕРВЕР] Журнал аудиту: %s", store.Dir())

	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return fmt.Errorf("відкриття mTLS-слухача %s: %w", *listen, err)
	}
	logger.Printf("[СЕРВЕР] Слухач mTLS відкрито на порту %s", *listen)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	serveErr := make(chan error, 1)
	go func() { serveErr <- gw.Serve(ctx, listener) }()

	select {
	case <-ctx.Done():
		logger.Println("[СЕРВЕР] Отримано сигнал завершення. Закриваємо слухач...")
		if err := <-serveErr; err != nil {
			logger.Printf("[СЕРВЕР] Помилка під час зупинки: %v", err)
			return err
		}
		logger.Println("[СЕРВЕР] Усі сесії завершено. Шлюз зупинено коректно.")
		return nil
	case err := <-serveErr:
		if err != nil {
			return err
		}
		logger.Println("[СЕРВЕР] Слухач закрито. Шлюз зупинено.")
		return nil
	}
}

func parseTLSVersion(s string) (uint16, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1.2", "tls1.2", "tls12":
		return tls.VersionTLS12, nil
	case "1.3", "tls1.3", "tls13", "":
		return tls.VersionTLS13, nil
	default:
		return 0, fmt.Errorf("невідома версія TLS %q: підтримуються 1.2 і 1.3", s)
	}
}

func splitRecipients(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func portOf(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return port
}

func certificateWord(n int) string {
	switch {
	case n%10 == 1 && n%100 != 11:
		return "сертифікат"
	case n%10 >= 2 && n%10 <= 4 && (n%100 < 10 || n%100 >= 20):
		return "сертифікати"
	default:
		return "сертифікатів"
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
