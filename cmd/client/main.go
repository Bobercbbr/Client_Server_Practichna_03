// Command client - авторизований mTLS-агент диспетчеризації.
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
		fmt.Fprintln(os.Stderr, "[КЛІЄНТ] ❌ ПОМИЛКА:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		addr       = flag.String("addr", "127.0.0.1:8443", "адреса mTLS-шлюзу")
		certDir    = flag.String("certs", "certs", "директорія з client.crt, client.key і ca.crt")
		caFile     = flag.String("ca", "", "шлях до ca.crt (за замовчуванням <certs>/ca.crt)")
		serverName = flag.String("server-name", "localhost", "ім'я сервера для перевірки сертифіката")
		message    = flag.String("msg", "CRITICAL_ERROR: Database connection timeout on node-04", "текст алерту")
		timeout    = flag.Duration("timeout", 10*time.Second, "таймаут з'єднання")
	)
	flag.Parse()

	if strings.TrimSpace(*message) == "" {
		return fmt.Errorf("порожній текст алерту")
	}
	if *caFile == "" {
		*caFile = filepath.Join(*certDir, "ca.crt")
	}

	clientCert, leaf, err := pki.LoadKeyPair(
		filepath.Join(*certDir, "client.crt"),
		filepath.Join(*certDir, "client.key"),
	)
	if err != nil {
		return err
	}
	caPool, _, err := pki.LoadCertPool(*caFile)
	if err != nil {
		return err
	}

	fmt.Println("=== Агент диспетчеризації (mTLS Client) ===")
	fmt.Printf("[КЛІЄНТ] Завантажено сертифікат клієнта: %s (CN=%s)\n",
		filepath.Join(*certDir, "client.crt"), leaf.Subject.CommonName)
	fmt.Printf("[КЛІЄНТ] Серійний номер: %s, дійсний до %s\n",
		pki.IdentityOf(leaf).SerialNumber, leaf.NotAfter.Format("2006-01-02"))
	fmt.Printf("[КЛІЄНТ] Підключення до шлюзу %s...\n", *addr)

	dialer := &net.Dialer{Timeout: *timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", *addr, &tls.Config{
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      caPool,
		ServerName:   *serverName,
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		return fmt.Errorf("mTLS-рукостискання: %w", err)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	fmt.Printf("[КЛІЄНТ] mTLS-рукостискання успішне. Використано протокол %s\n", tls.VersionName(state.Version))
	fmt.Printf("[КЛІЄНТ] Шифр: %s\n", tls.CipherSuiteName(state.CipherSuite))
	if len(state.PeerCertificates) > 0 {
		fmt.Printf("[КЛІЄНТ] Сертифікат шлюзу перевірено: CN=%s\n", state.PeerCertificates[0].Subject.CommonName)
	}

	_ = conn.SetDeadline(time.Now().Add(*timeout))
	if _, err := io.WriteString(conn, *message+"\n"); err != nil {
		return fmt.Errorf("відправка алерту: %w", err)
	}
	fmt.Printf("[КЛІЄНТ] Відправка алерту: %s\n", *message)

	reader := bufio.NewReader(conn)
	response, err := reader.ReadString('\n')
	if err != nil && err != io.EOF {
		return fmt.Errorf("читання відповіді: %w", err)
	}
	response = strings.TrimSpace(response)
	if response == "" {
		return fmt.Errorf("сервер закрив з'єднання без відповіді")
	}
	fmt.Printf("[КЛІЄНТ] Відповідь від сервера: %s\n", response)
	fmt.Println("[КЛІЄНТ] Сесію успішно завершено.")

	if strings.Contains(response, "FAILED") {
		return fmt.Errorf("шлюз повідомив про помилку доставки")
	}
	return nil
}
