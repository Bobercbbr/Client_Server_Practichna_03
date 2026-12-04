package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/alert"
	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/pki"
)

func TestStoreSaveWritesReportAndJSONL(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}

	now := time.Date(2026, 12, 4, 15, 4, 5, 0, time.FixedZone("EET", 2*3600))
	event, _ := alert.Parse("CRITICAL_ERROR: Database connection timeout on node-04", now)
	rec := &Record{
		IncidentID:  "INC-TEST-001",
		Timestamp:   now,
		RemoteAddr:  "127.0.0.1:58432",
		TLSVersion:  "TLS 1.3",
		CipherSuite: "TLS_AES_128_GCM_SHA256",
		Identity: pki.Identity{
			CommonName:        "dispatcher-agent-01",
			SerialNumber:      "49:20:48:A1",
			Issuer:            "CN=MyRootCA",
			NotBefore:         now.Add(-time.Hour),
			NotAfter:          now.Add(360 * 24 * time.Hour),
			FingerprintSHA256: "AA:BB:CC",
		},
		Alert:        event,
		MailStatus:   "SENT",
		CertDaysLeft: 360,
	}

	path, err := store.Save(rec)
	if err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	if path != filepath.Join(dir, "INC-TEST-001.log") {
		t.Errorf("Save() path = %q", path)
	}
	if rec.ReportFile != path {
		t.Errorf("ReportFile = %q", rec.ReportFile)
	}

	report, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("читання звіту: %v", err)
	}
	for _, want := range []string{
		"SECURE ALERT GATEWAY - INCIDENT REPORT",
		"INC-TEST-001",
		"dispatcher-agent-01",
		"Database connection timeout on node-04",
		"TLS 1.3 / TLS_AES_128_GCM_SHA256",
		"SMTP status   : SENT",
	} {
		if !strings.Contains(string(report), want) {
			t.Errorf("у звіті немає %q", want)
		}
	}

	raw, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatalf("читання audit.jsonl: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 1 {
		t.Fatalf("у audit.jsonl %d рядків, очікували 1", len(lines))
	}
	var decoded Record
	if err := json.Unmarshal([]byte(lines[0]), &decoded); err != nil {
		t.Fatalf("JSONL не парситься: %v", err)
	}
	if decoded.IncidentID != rec.IncidentID || decoded.MailStatus != "SENT" {
		t.Errorf("JSONL = %+v", decoded)
	}
}

func TestStoreSaveAppendsMultipleRecords(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, id := range []string{"INC-A", "INC-B"} {
		event, _ := alert.Parse("WARN: test", now)
		rec := &Record{
			IncidentID: id,
			Timestamp:  now,
			Identity:   pki.Identity{CommonName: "agent"},
			Alert:      event,
			MailStatus: "SENT",
		}
		if _, err := store.Save(rec); err != nil {
			t.Fatalf("Save(%s) error = %v", id, err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(store.Dir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(raw), "\n"); got != 2 {
		t.Errorf("рядків у JSONL: %d, очікували 2", got)
	}
}

func TestNewStoreRejectsEmptyDir(t *testing.T) {
	if _, err := NewStore("   "); err == nil {
		t.Error("очікували помилку для порожньої директорії")
	}
}
