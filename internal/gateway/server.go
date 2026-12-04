// Package gateway реалізує mTLS-сервер критичних сповіщень: приймає
// лише клієнтів зі спільним CA, веде аудит і передає подію notifier-у.
package gateway

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/alert"
	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/audit"
	"github.com/Bobercbbr/Client_Server_Practichna_03/internal/pki"
)

const (
	// AckVerified - підтвердження базового рівня.
	AckVerified = "[SERVER]: ALERT RECEIVED AND VERIFIED"
	// AckDispatched - підтвердження після успішної відправки листа.
	AckDispatched = "[SERVER]: ALERT PROCESSED AND DISPATCHED"
)

// Notifier відправляє сповіщення про подію.
type Notifier interface {
	Notify(ctx context.Context, rec *audit.Record) error
}

// Config - параметри шлюзу.
type Config struct {
	Addr             string
	TLS              *tls.Config
	Store            *audit.Store
	Notifier         Notifier
	Logger           *log.Logger
	ReadTimeout      time.Duration
	WriteTimeout     time.Duration
	HandshakeTimeout time.Duration
	DispatchTimeout  time.Duration
	Now              func() time.Time
}

// Server - mTLS-шлюз. Один екземпляр обслуговує багато з'єднань.
type Server struct {
	cfg Config
	wg  sync.WaitGroup
	seq atomic.Uint64
}

// New перевіряє обов'язкові залежності та створює сервер.
func New(cfg Config) (*Server, error) {
	if cfg.TLS == nil {
		return nil, errors.New("не задано TLS-конфігурацію")
	}
	if cfg.TLS.ClientAuth != tls.RequireAndVerifyClientCert {
		return nil, errors.New("mTLS вимагає tls.RequireAndVerifyClientCert")
	}
	if cfg.Store == nil {
		return nil, errors.New("не задано сховище аудиту")
	}
	if cfg.Notifier == nil {
		return nil, errors.New("не задано відправник сповіщень")
	}
	if cfg.Logger == nil {
		cfg.Logger = log.New(os.Stdout, "", 0)
	}
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = 10 * time.Second
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = 10 * time.Second
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 10 * time.Second
	}
	if cfg.DispatchTimeout <= 0 {
		cfg.DispatchTimeout = 20 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Server{cfg: cfg}, nil
}

// ListenAndServe відкриває TCP-слухач і працює до скасування ctx.
func (s *Server) ListenAndServe(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return fmt.Errorf("відкриття mTLS-слухача %s: %w", s.cfg.Addr, err)
	}
	s.cfg.Logger.Printf("[СЕРВЕР] Слухач mTLS відкрито на порту %s", s.cfg.Addr)
	return s.Serve(ctx, listener)
}

// Serve обслуговує з'єднання на переданому TCP-слухачі. TLS-обгортка
// накладається тут, тому тести можуть передати слухач на вільному порту.
func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	listener = tls.NewListener(listener, s.cfg.TLS)
	done := make(chan struct{})
	defer close(done)

	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
		case <-done:
		}
	}()

	var acceptErr error
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			acceptErr = fmt.Errorf("прийом з'єднання: %w", err)
			break
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(ctx, conn)
		}()
	}

	s.wg.Wait()
	return acceptErr
}

func (s *Server) handle(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		s.cfg.Logger.Printf("[ВІДХИЛЕНО] Не TLS-з'єднання від %s", conn.RemoteAddr())
		return
	}

	hsCtx, cancel := context.WithTimeout(ctx, s.cfg.HandshakeTimeout)
	err := tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		s.cfg.Logger.Printf("[ВІДХИЛЕНО] TLS-рукостискання від %s не завершено", conn.RemoteAddr())
		s.cfg.Logger.Printf("           причина: %v", err)
		return
	}

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		s.cfg.Logger.Printf("[ВІДХИЛЕНО] Клієнт %s не надав сертифікат", conn.RemoteAddr())
		return
	}

	now := s.cfg.Now()
	identity := pki.IdentityOf(state.PeerCertificates[0])
	remote := conn.RemoteAddr().String()
	tlsVersion := tls.VersionName(state.Version)
	cipher := tls.CipherSuiteName(state.CipherSuite)

	s.cfg.Logger.Printf("[ПІДКЛЮЧЕННЯ] Встановлено TLS-з'єднання від %s", remote)
	s.cfg.Logger.Printf("[АУДИТ ZERO TRUST] Клієнт верифікований: %s", identity.ShortString())
	s.cfg.Logger.Printf("[АУДИТ ZERO TRUST] Видавець: %s", identity.Issuer)
	s.cfg.Logger.Printf("[АУДИТ ZERO TRUST] Дійсний до %s (%d дн.)",
		identity.NotAfter.Format("2006-01-02"), identity.DaysLeft(now))
	s.cfg.Logger.Printf("[АУДИТ ZERO TRUST] SHA-256: %s", identity.ShortFingerprint())
	s.cfg.Logger.Printf("[АУДИТ ZERO TRUST] Транспорт: %s / %s", tlsVersion, cipher)

	_ = conn.SetReadDeadline(now.Add(s.cfg.ReadTimeout))
	reader := bufio.NewReaderSize(io.LimitReader(conn, alert.MaxLength+2), 4096)
	line, readErr := reader.ReadString('\n')
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		s.cfg.Logger.Printf("[ПОМИЛКА] Читання повідомлення від %s: %v", remote, readErr)
		return
	}

	event, err := alert.Parse(line, now)
	if err != nil {
		s.cfg.Logger.Printf("[ВІДХИЛЕНО] Некоректний алерт від %s: %v", remote, err)
		s.writeAck(conn, "[SERVER]: ALERT REJECTED: "+err.Error())
		return
	}

	serialSuffix := shortSerial(identity.SerialNumber)
	incidentID := fmt.Sprintf("INC-%s-%03d-%s",
		now.Format("20060102-150405"), s.seq.Add(1)%1000, serialSuffix)

	rec := &audit.Record{
		IncidentID:   incidentID,
		Timestamp:    now,
		RemoteAddr:   remote,
		TLSVersion:   tlsVersion,
		CipherSuite:  cipher,
		Identity:     identity,
		Alert:        event,
		CertDaysLeft: identity.DaysLeft(now),
	}

	s.cfg.Logger.Printf("[ПОВІДОМЛЕННЯ] Отримано інцидент: %s", event.Raw)
	s.cfg.Logger.Printf("[SMTP] Формування MIME-повідомлення (HTML + вкладення incident_report.log)...")

	dispatchCtx, cancelDispatch := context.WithTimeout(ctx, s.cfg.DispatchTimeout)
	err = s.cfg.Notifier.Notify(dispatchCtx, rec)
	cancelDispatch()

	ack := AckVerified
	if err != nil {
		rec.MailStatus = "FAILED"
		rec.MailError = err.Error()
		s.cfg.Logger.Printf("[SMTP] ❌ Помилка доставки: %v", err)
		ack += "; ALERT DISPATCH FAILED"
	} else {
		rec.MailStatus = "SENT"
		s.cfg.Logger.Printf("[SMTP] ✅ Лист про аварію успішно доставлено до поштового шлюзу!")
		ack += "; " + strings.TrimPrefix(AckDispatched, "[SERVER]: ")
	}

	reportPath, saveErr := s.cfg.Store.Save(rec)
	if saveErr != nil {
		s.cfg.Logger.Printf("[АУДИТ] ❌ Не вдалося зберегти звіт: %v", saveErr)
	} else {
		s.cfg.Logger.Printf("[АУДИТ] Звіт збережено: %s", reportPath)
	}

	s.cfg.Logger.Printf("[ВІДПОВІДЬ] Клієнту надіслано статус: %s", ack)
	s.writeAck(conn, ack)
}

func (s *Server) writeAck(conn net.Conn, text string) {
	_ = conn.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
	if _, err := io.WriteString(conn, text+"\n"); err != nil {
		s.cfg.Logger.Printf("[ПОМИЛКА] Відправка підтвердження: %v", err)
	}
}

func shortSerial(serial string) string {
	clean := strings.NewReplacer(":", "", "-", "").Replace(serial)
	if len(clean) > 8 {
		clean = clean[len(clean)-8:]
	}
	if clean == "" {
		return "UNKNOWN"
	}
	return clean
}
