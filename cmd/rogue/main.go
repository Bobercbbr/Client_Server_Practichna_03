// Command rogue перевіряє, що шлюз відхиляє клієнтів без сертифіката
// або з сертифікатом, підписаним стороннім CA.
package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/pki"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "[ТЕСТ] ❌", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		addr       = flag.String("addr", "127.0.0.1:8443", "адреса mTLS-шлюзу")
		certDir    = flag.String("certs", "certs", "директорія з ca.crt")
		mode       = flag.String("mode", "none", "none - без сертифіката, rogue - сертифікат стороннього CA")
		serverName = flag.String("server-name", "localhost", "ім'я сервера для перевірки")
		timeout    = flag.Duration("timeout", 8*time.Second, "таймаут з'єднання")
	)
	flag.Parse()

	caPool, _, err := pki.LoadCertPool(filepath.Join(*certDir, "ca.crt"))
	if err != nil {
		return err
	}

	cfg := &tls.Config{
		RootCAs:    caPool,
		ServerName: *serverName,
		MinVersion: tls.VersionTLS12,
	}

	switch strings.ToLower(*mode) {
	case "none":
		fmt.Println("[ТЕСТ] Спроба підключення без клієнтського сертифіката...")
	case "rogue":
		cert, _, err := pki.LoadKeyPair(
			filepath.Join(*certDir, "rogue", "rogue-client.crt"),
			filepath.Join(*certDir, "rogue", "rogue-client.key"),
		)
		if err != nil {
			return err
		}
		cfg.Certificates = []tls.Certificate{cert}
		// Клієнт Go за замовчуванням не надсилає сертифікат, чий видавець
		// не входить у список acceptable CA сервера. Повертаємо його явно,
		// щоб перевірити саме відмову сервера під час верифікації ланцюжка.
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &cert, nil
		}
		fmt.Println("[ТЕСТ] Спроба підключення із сертифікатом стороннього CA...")
	default:
		return fmt.Errorf("невідомий режим %q: очікується none або rogue", *mode)
	}

	dialer := &net.Dialer{Timeout: *timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", *addr, cfg)
	if err != nil {
		fmt.Printf("[ОЧІКУВАНО] Шлюз відхилив з'єднання під час TLS-рукостискання:\n           %v\n", err)
		return nil
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(*timeout))
	if _, err := io.WriteString(conn, "CRITICAL_ERROR: unauthorized probe\n"); err != nil {
		fmt.Printf("[ОЧІКУВАНО] Шлюз розірвав з'єднання після рукостискання: %v\n", err)
		return nil
	}
	line, readErr := bufio.NewReader(conn).ReadString('\n')
	if readErr != nil {
		fmt.Printf("[ОЧІКУВАНО] Шлюз закрив сесію без підтвердження: %v\n", readErr)
		return nil
	}
	fmt.Printf("[НЕБЕЗПЕКА] Шлюз прийняв неавторизованого клієнта! Відповідь: %s", line)
	return fmt.Errorf("захист mTLS не спрацював: неавторизований клієнт отримав відповідь")
}
