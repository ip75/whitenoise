package proxy

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/ip75/whitenoise/internal/udpframe"
)

const (
	udpBufSize = udpframe.MaxPayload + udpframe.Overhead + 256
	sessionTTL = 5 * time.Minute
)

// udpSession tracks the outbound UDP connection for one client address.
type udpSession struct {
	conn       *net.UDPConn
	clientAddr *net.UDPAddr
	cipher     *udpframe.Cipher // created once, reused for all datagrams
	lastSeen   time.Time
	mu         sync.Mutex
}

// UDPServer listens for encrypted UDP datagrams and proxies them to targets.
type UDPServer struct {
	cfg    ServerConfig
	cipher *udpframe.Cipher // shared read-only cipher for decryption
}

func NewUDPServer(cfg ServerConfig) (*UDPServer, error) {
	c, err := udpframe.NewCipher(cfg.Key)
	if err != nil {
		return nil, err
	}
	return &UDPServer{cfg: cfg, cipher: c}, nil
}

// Run starts the UDP server and blocks until ctx is cancelled.
func (s *UDPServer) Run(ctx context.Context) error {
	addr, err := net.ResolveUDPAddr("udp", s.cfg.ListenAddr)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()

	go func() {
		<-ctx.Done()
		conn.Close()
	}()

	slog.Info("udp server listening", "addr", s.cfg.ListenAddr)

	// sessions maps clientAddr.String() → *udpSession
	var sessions sync.Map

	// background reaper for idle sessions
	go s.reapSessions(ctx, &sessions)

	buf := make([]byte, udpBufSize)
	for {
		n, clientAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			slog.Warn("udp read", "err", err)
			continue
		}

		datagram := make([]byte, n)
		copy(datagram, buf[:n])
		go s.handleDatagram(conn, clientAddr, datagram, &sessions)
	}
}

func (s *UDPServer) handleDatagram(
	srv *net.UDPConn,
	clientAddr *net.UDPAddr,
	datagram []byte,
	sessions *sync.Map,
) {
	// Reuse the server-level cipher — XChaCha20-Poly1305 Open is stateless.
	target, payload, err := s.cipher.Open(datagram)
	if err != nil {
		slog.Debug("udp open", "client", clientAddr, "err", err)
		return
	}
	if target == "" {
		slog.Debug("udp: received reply-direction datagram from client, ignoring")
		return
	}

	key := clientAddr.String()
	raw, _ := sessions.LoadOrStore(key, &udpSession{clientAddr: clientAddr})
	sess := raw.(*udpSession)

	sess.mu.Lock()
	sess.lastSeen = time.Now()

	// Lazy-create the outbound socket and per-session cipher.
	if sess.conn == nil {
		targetAddr, err := net.ResolveUDPAddr("udp", target)
		if err != nil {
			sess.mu.Unlock()
			slog.Warn("udp resolve target", "target", target, "err", err)
			return
		}
		uc, err := net.DialUDP("udp", nil, targetAddr)
		if err != nil {
			sess.mu.Unlock()
			slog.Warn("udp dial target", "target", target, "err", err)
			return
		}
		// Each session gets its own cipher instance for pumpReplies goroutine.
		sc, err := udpframe.NewCipher(s.cfg.Key)
		if err != nil {
			sess.mu.Unlock()
			slog.Warn("udp session cipher", "err", err)
			return
		}
		sess.conn = uc
		sess.cipher = sc
		slog.Info("udp session opened", "client", clientAddr, "target", target)

		// Start reply pump for this session.
		go s.pumpReplies(srv, sess)
	}
	outConn := sess.conn
	sess.mu.Unlock()

	timeout := time.Duration(s.cfg.TimeoutSeconds) * time.Second
	_ = outConn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := outConn.Write(payload); err != nil {
		slog.Warn("udp write target", "err", err)
	}
}

// pumpReplies reads datagrams from the target and sends them back encrypted.
func (s *UDPServer) pumpReplies(srv *net.UDPConn, sess *udpSession) {
	buf := make([]byte, udpBufSize)
	timeout := time.Duration(s.cfg.TimeoutSeconds) * time.Second

	for {
		_ = sess.conn.SetReadDeadline(time.Now().Add(timeout))
		n, err := sess.conn.Read(buf)
		if err != nil {
			// Session timed out or closed — reaper will clean up.
			return
		}

		// Use the per-session cipher — created once, reused here.
		enc, err := sess.cipher.Seal("", buf[:n]) // empty target = reply
		if err != nil {
			slog.Warn("udp seal reply", "err", err)
			continue
		}

		if _, err := srv.WriteToUDP(enc, sess.clientAddr); err != nil {
			slog.Warn("udp write client", "err", err)
			return
		}
	}
}

func (s *UDPServer) reapSessions(ctx context.Context, sessions *sync.Map) {
	ticker := time.NewTicker(sessionTTL / 2)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sessions.Range(func(k, v any) bool {
				sess := v.(*udpSession)
				sess.mu.Lock()
				idle := time.Since(sess.lastSeen) > sessionTTL
				conn := sess.conn
				sess.mu.Unlock()
				if idle {
					if conn != nil {
						conn.Close()
					}
					sessions.Delete(k)
					slog.Debug("udp session reaped", "client", k)
				}
				return true
			})
		}
	}
}
