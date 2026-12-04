// Package pki завантажує X.509-матеріал локального PKI та описує
// ідентичність клієнта, яку сервер отримав під час mTLS-рукостискання.
package pki

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"time"
)

// Identity - стислий, але повний опис сертифіката для журналу аудиту
// та тексту поштового сповіщення.
type Identity struct {
	CommonName        string    `json:"common_name"`
	Organization      []string  `json:"organization,omitempty"`
	SerialNumber      string    `json:"serial_number"`
	SerialDecimal     string    `json:"serial_decimal"`
	Issuer            string    `json:"issuer"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	DNSNames          []string  `json:"dns_names,omitempty"`
	FingerprintSHA256 string    `json:"fingerprint_sha256"`
}

// String повертає короткий підпис для консолі, як у прикладі до роботи:
// "CN=dispatcher-agent-01, Серійний номер=492048...".
func (i Identity) String() string {
	return fmt.Sprintf("CN=%s, Серійний номер=%s", i.CommonName, i.SerialNumber)
}

// ShortString - компактний варіант для рядка журналу, щоб довгий
// серійний номер не розривав вивід консолі.
func (i Identity) ShortString() string {
	serial := i.SerialNumber
	if len(serial) > 17 {
		serial = serial[:17] + "..."
	}
	return fmt.Sprintf("CN=%s, Серійний номер=%s", i.CommonName, serial)
}

// ShortFingerprint повертає початок відбитка для консолі.
// Повний відбиток залишається у звіті та JSONL-аудиті.
func (i Identity) ShortFingerprint() string {
	fp := i.FingerprintSHA256
	if len(fp) > 23 {
		fp = fp[:23] + "..."
	}
	return fp
}

// DaysLeft повертає кількість повних днів до завершення терміну дії.
// Від'ємне значення означає, що сертифікат уже прострочений.
func (i Identity) DaysLeft(now time.Time) int {
	return int(i.NotAfter.Sub(now).Hours() / 24)
}

// IdentityOf перетворює сертифікат у структуру для аудиту.
func IdentityOf(cert *x509.Certificate) Identity {
	sum := sha256.Sum256(cert.Raw)
	return Identity{
		CommonName:        cert.Subject.CommonName,
		Organization:      append([]string(nil), cert.Subject.Organization...),
		SerialNumber:      formatSerial(cert.SerialNumber.Text(16)),
		SerialDecimal:     cert.SerialNumber.String(),
		Issuer:            cert.Issuer.String(),
		NotBefore:         cert.NotBefore,
		NotAfter:          cert.NotAfter,
		DNSNames:          append([]string(nil), cert.DNSNames...),
		FingerprintSHA256: formatFingerprint(sum[:]),
	}
}

func formatSerial(hexSerial string) string {
	h := strings.ToUpper(hexSerial)
	if len(h)%2 == 1 {
		h = "0" + h
	}
	parts := make([]string, 0, len(h)/2)
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

func formatFingerprint(raw []byte) string {
	h := strings.ToUpper(hex.EncodeToString(raw))
	parts := make([]string, 0, len(h)/2)
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// LoadCertPool читає PEM-файл із одним або кількома сертифікатами.
// Повертає пул, кількість доданих сертифікатів і помилку.
func LoadCertPool(path string) (*x509.CertPool, int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, fmt.Errorf("читання CA %q: %w", path, err)
	}

	pool := x509.NewCertPool()
	count := 0
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, 0, fmt.Errorf("розбір сертифіката з %q: %w", path, err)
		}
		pool.AddCert(cert)
		count++
	}
	if count == 0 {
		return nil, 0, fmt.Errorf("у файлі %q не знайдено жодного сертифіката PEM", path)
	}
	return pool, count, nil
}

// LoadKeyPair завантажує пару сертифікат/ключ і повертає також leaf-
// сертифікат, щоб не парсити його повторно.
func LoadKeyPair(certFile, keyFile string) (tls.Certificate, *x509.Certificate, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("завантаження пари %q / %q: %w", certFile, keyFile, err)
	}
	if len(pair.Certificate) == 0 {
		return tls.Certificate{}, nil, fmt.Errorf("сертифікат %q порожній", certFile)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("розбір сертифіката %q: %w", certFile, err)
	}
	pair.Leaf = leaf
	return pair, leaf, nil
}

// VerifyChain перевіряє, що cert підписаний довіреним CA і придатний
// для вказаного призначення. Використовується в тестах і діагностиці.
func VerifyChain(cert *x509.Certificate, roots *x509.CertPool, usage x509.ExtKeyUsage, dnsName string) error {
	_, err := cert.Verify(x509.VerifyOptions{
		Roots:     roots,
		DNSName:   dnsName,
		KeyUsages: []x509.ExtKeyUsage{usage},
	})
	return err
}
