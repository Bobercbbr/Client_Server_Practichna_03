// Command certinfo друкує ключові поля X.509-сертифіката: суб'єкт,
// видавця, SAN, серійний номер, термін дії та відбиток SHA-256.
package main

import (
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/pki"
)

func main() {
	path := flag.String("file", "certs/client.crt", "PEM-файл сертифіката")
	flag.Parse()

	cert, err := loadCertificate(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ПОМИЛКА:", err)
		os.Exit(1)
	}

	id := pki.IdentityOf(cert)
	fmt.Printf("Файл          : %s\n", *path)
	fmt.Printf("Subject       : %s\n", cert.Subject.String())
	fmt.Printf("Issuer        : %s\n", cert.Issuer.String())
	fmt.Printf("Serial        : %s\n", id.SerialNumber)
	fmt.Printf("Valid from    : %s\n", cert.NotBefore.Format("2006-01-02 15:04:05 MST"))
	fmt.Printf("Valid until   : %s\n", cert.NotAfter.Format("2006-01-02 15:04:05 MST"))
	fmt.Printf("SHA-256       : %s\n", id.FingerprintSHA256)
	if len(cert.DNSNames) > 0 {
		fmt.Printf("SAN DNS       : %s\n", strings.Join(cert.DNSNames, ", "))
	}
	if len(cert.IPAddresses) > 0 {
		ips := make([]string, 0, len(cert.IPAddresses))
		for _, ip := range cert.IPAddresses {
			ips = append(ips, ip.String())
		}
		fmt.Printf("SAN IP        : %s\n", strings.Join(ips, ", "))
	}
	usages := make([]string, 0, len(cert.ExtKeyUsage))
	for _, u := range cert.ExtKeyUsage {
		switch u {
		case x509.ExtKeyUsageServerAuth:
			usages = append(usages, "serverAuth")
		case x509.ExtKeyUsageClientAuth:
			usages = append(usages, "clientAuth")
		default:
			usages = append(usages, fmt.Sprintf("usage(%d)", u))
		}
	}
	fmt.Printf("Extended usage: %s\n", strings.Join(usages, ", "))
	fmt.Printf("Is CA         : %t\n", cert.IsCA)
	if cert.IsCA {
		fmt.Printf("Key usage     : %s\n", keyUsage(cert))
	}
}

func loadCertificate(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("читання %q: %w", path, err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("у файлі %q немає PEM-сертифіката", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

func keyUsage(cert *x509.Certificate) string {
	var used []string
	checks := []struct {
		flag x509.KeyUsage
		name string
	}{
		{x509.KeyUsageCertSign, "certSign"},
		{x509.KeyUsageCRLSign, "crlSign"},
		{x509.KeyUsageDigitalSignature, "digitalSignature"},
		{x509.KeyUsageKeyEncipherment, "keyEncipherment"},
	}
	for _, c := range checks {
		if cert.KeyUsage&c.flag != 0 {
			used = append(used, c.name)
		}
	}
	if len(used) == 0 {
		return "-"
	}
	return strings.Join(used, ", ")
}
