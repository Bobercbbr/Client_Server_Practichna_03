package pki_test

import (
	"crypto/x509"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/pki"
	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/testcert"
)

func TestLoadKeyPairAndIdentity(t *testing.T) {
	bundle, err := testcert.New(t.TempDir())
	if err != nil {
		t.Fatalf("testcert.New() error = %v", err)
	}

	pair, leaf, err := pki.LoadKeyPair(
		filepath.Join(bundle.Dir, "client.crt"),
		filepath.Join(bundle.Dir, "client.key"),
	)
	if err != nil {
		t.Fatalf("LoadKeyPair() error = %v", err)
	}
	if len(pair.Certificate) == 0 {
		t.Fatal("порожній ланцюжок сертифікатів")
	}
	if leaf.Subject.CommonName != "dispatcher-agent-01" {
		t.Errorf("CN = %q", leaf.Subject.CommonName)
	}

	id := pki.IdentityOf(leaf)
	if id.CommonName != "dispatcher-agent-01" {
		t.Errorf("Identity.CommonName = %q", id.CommonName)
	}
	if !strings.Contains(id.SerialNumber, ":") {
		t.Errorf("серійний номер не відформатовано: %q", id.SerialNumber)
	}
	if len(id.FingerprintSHA256) != 95 {
		t.Errorf("довжина відбитка = %d, очікували 95", len(id.FingerprintSHA256))
	}
	if id.DaysLeft(leaf.NotBefore) < 300 {
		t.Errorf("DaysLeft = %d", id.DaysLeft(leaf.NotBefore))
	}
}

func TestLoadCertPool(t *testing.T) {
	bundle, err := testcert.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pool, count, err := pki.LoadCertPool(filepath.Join(bundle.Dir, "ca.crt"))
	if err != nil {
		t.Fatalf("LoadCertPool() error = %v", err)
	}
	if count != 1 {
		t.Errorf("count = %d, очікували 1", count)
	}
	if err := pki.VerifyChain(bundle.ClientLeaf, pool, x509.ExtKeyUsageClientAuth, ""); err != nil {
		t.Errorf("клієнтський сертифікат не верифікується: %v", err)
	}
}

func TestLoadCertPoolRejectsMissingFile(t *testing.T) {
	if _, _, err := pki.LoadCertPool(filepath.Join(t.TempDir(), "missing.crt")); err == nil {
		t.Error("очікували помилку для відсутнього файлу")
	}
}
