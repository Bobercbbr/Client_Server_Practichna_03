// Package testcert створює тимчасовий локальний PKI для інтеграційних
// тестів: Root CA, серверний, клієнтський і сторонній сертифікати.
package testcert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// Bundle містить готові до використання сертифікати та шляхи до файлів.
type Bundle struct {
	Dir        string
	CACert     *x509.Certificate
	CAPool     *x509.CertPool
	ServerCert tls.Certificate
	ClientCert tls.Certificate
	ClientLeaf *x509.Certificate
	RogueCert  tls.Certificate
}

// New генерує повний набір сертифікатів у dir (створює його за потреби).
func New(dir string) (*Bundle, error) {
	if err := os.MkdirAll(filepath.Join(dir, "rogue"), 0o755); err != nil {
		return nil, err
	}

	now := time.Now()
	caKey, caCert, caPEM, err := newCA("MyRootCA", now)
	if err != nil {
		return nil, err
	}

	serverKey, serverCert, err := newLeaf(leafOptions{
		commonName:  "localhost",
		dnsNames:    []string{"localhost"},
		ipAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		usage:       x509.ExtKeyUsageServerAuth,
		notBefore:   now.Add(-time.Hour),
		notAfter:    now.Add(365 * 24 * time.Hour),
		parent:      caCert,
		parentKey:   caKey,
		serial:      1001,
	})
	if err != nil {
		return nil, err
	}

	clientKey, clientCert, err := newLeaf(leafOptions{
		commonName: "dispatcher-agent-01",
		org:        []string{"Secure Alert Gateway"},
		usage:      x509.ExtKeyUsageClientAuth,
		notBefore:  now.Add(-time.Hour),
		notAfter:   now.Add(365 * 24 * time.Hour),
		parent:     caCert,
		parentKey:  caKey,
		serial:     2001,
	})
	if err != nil {
		return nil, err
	}

	rogueKey, rogueCA, _, err := newCA("RogueRootCA", now)
	if err != nil {
		return nil, err
	}
	rogueClientKey, rogueClient, err := newLeaf(leafOptions{
		commonName: "rogue-agent",
		usage:      x509.ExtKeyUsageClientAuth,
		notBefore:  now.Add(-time.Hour),
		notAfter:   now.Add(365 * 24 * time.Hour),
		parent:     rogueCA,
		parentKey:  rogueKey,
		serial:     3001,
	})
	if err != nil {
		return nil, err
	}

	bundle := &Bundle{
		Dir:        dir,
		CACert:     caCert,
		CAPool:     x509.NewCertPool(),
		ClientLeaf: clientCert,
	}
	bundle.CAPool.AddCert(caCert)

	if bundle.ServerCert, err = pair(serverCert, serverKey); err != nil {
		return nil, err
	}
	if bundle.ClientCert, err = pair(clientCert, clientKey); err != nil {
		return nil, err
	}
	if bundle.RogueCert, err = pair(rogueClient, rogueClientKey); err != nil {
		return nil, err
	}

	files := map[string][]byte{
		"ca.crt":                 caPEM,
		"server.crt":             encodeCert(serverCert),
		"server.key":             encodeKey(serverKey),
		"client.crt":             encodeCert(clientCert),
		"client.key":             encodeKey(clientKey),
		"rogue/rogue-client.crt": encodeCert(rogueClient),
		"rogue/rogue-client.key": encodeKey(rogueClientKey),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), data, 0o600); err != nil {
			return nil, err
		}
	}
	return bundle, nil
}

type leafOptions struct {
	commonName  string
	org         []string
	dnsNames    []string
	ipAddresses []net.IP
	usage       x509.ExtKeyUsage
	notBefore   time.Time
	notAfter    time.Time
	parent      *x509.Certificate
	parentKey   *ecdsa.PrivateKey
	serial      int64
}

func newCA(name string, now time.Time) (*ecdsa.PrivateKey, *x509.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name, Organization: []string{"Secure Alert Lab"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	return key, cert, encodeCert(cert), nil
}

func newLeaf(opts leafOptions) (*ecdsa.PrivateKey, *x509.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(opts.serial),
		Subject:               pkix.Name{CommonName: opts.commonName, Organization: opts.org},
		NotBefore:             opts.notBefore,
		NotAfter:              opts.notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{opts.usage},
		BasicConstraintsValid: true,
		DNSNames:              opts.dnsNames,
		IPAddresses:           opts.ipAddresses,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, opts.parent, &key.PublicKey, opts.parentKey)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return key, cert, nil
}

func pair(cert *x509.Certificate, key *ecdsa.PrivateKey) (tls.Certificate, error) {
	p, err := tls.X509KeyPair(encodeCert(cert), encodeKey(key))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("формування tls.Certificate: %w", err)
	}
	p.Leaf = cert
	return p, nil
}

func encodeCert(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func encodeKey(key *ecdsa.PrivateKey) []byte {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}
