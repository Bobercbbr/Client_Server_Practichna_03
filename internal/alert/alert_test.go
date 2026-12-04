package alert

import (
	"strings"
	"testing"
	"time"
)

func TestParseCritical(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

	got, err := Parse("  CRITICAL_ERROR: Database connection timeout on node-04 \r\n", now)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if got.Code != "CRITICAL_ERROR" {
		t.Errorf("Code = %q, очікували CRITICAL_ERROR", got.Code)
	}
	if got.Severity != "CRITICAL" {
		t.Errorf("Severity = %q, очікували CRITICAL", got.Severity)
	}
	if got.Body != "Database connection timeout on node-04" {
		t.Errorf("Body = %q", got.Body)
	}
	if got.Raw != "CRITICAL_ERROR: Database connection timeout on node-04" {
		t.Errorf("Raw = %q", got.Raw)
	}
	if !got.ReceivedAt.Equal(now) {
		t.Errorf("ReceivedAt = %v", got.ReceivedAt)
	}
	if got.SeverityLabel() != "КРИТИЧНА АВАРІЯ" {
		t.Errorf("SeverityLabel = %q", got.SeverityLabel())
	}
}

func TestParseSeverityVariants(t *testing.T) {
	now := time.Now()
	cases := []struct {
		raw      string
		severity string
		code     string
	}{
		{"ERROR: disk almost full", "ERROR", "ERROR"},
		{"WARN_CPU: load 91%", "WARNING", "WARN_CPU"},
		{"INFO: heartbeat", "INFO", "INFO"},
		{"FATAL_BUS: power unit failure", "CRITICAL", "FATAL_BUS"},
		{"Просто текст без коду", "INFO", ""},
	}
	for _, tc := range cases {
		got, err := Parse(tc.raw, now)
		if err != nil {
			t.Fatalf("Parse(%q) error = %v", tc.raw, err)
		}
		if got.Severity != tc.severity {
			t.Errorf("Parse(%q).Severity = %q, очікували %q", tc.raw, got.Severity, tc.severity)
		}
		if got.Code != tc.code {
			t.Errorf("Parse(%q).Code = %q, очікували %q", tc.raw, got.Code, tc.code)
		}
	}
}

func TestParseRejectsBadInput(t *testing.T) {
	if _, err := Parse("   \r\n", time.Now()); err == nil {
		t.Error("очікували помилку для порожнього повідомлення")
	}
	if _, err := Parse(strings.Repeat("A", MaxLength+1), time.Now()); err == nil {
		t.Error("очікували помилку для задовгого повідомлення")
	}
}

func TestShortSubject(t *testing.T) {
	a, _ := Parse("CRITICAL_ERROR: failure", time.Now())
	if got := a.ShortSubject(); got != "CRITICAL_ERROR" {
		t.Errorf("ShortSubject = %q", got)
	}

	long, _ := Parse(strings.Repeat("d", 80), time.Now())
	if got := long.ShortSubject(); len(got) > 60 || !strings.HasSuffix(got, "...") {
		t.Errorf("ShortSubject для довгого тексту = %q", got)
	}
}
