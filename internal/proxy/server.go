package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/ip75/whitenoise/internal/frame"
)

// ServerConfig holds server runtime options.
type ServerConfig struct {
	ListenAddr     string
	Key            []byte
	TimeoutSeconds int
}

// Server accepts encrypted connections from clients and proxies them to
// arbitrary TCP targets.
type Server struct {
	cfg ServerConfig
}

func NewServer(cfg ServerConfig) *Server {
	return &Server{cfg: cfg}
}

// Run starts the server and blocks until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", s.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}

	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil // context cancelled
			}
			slog.Warn("accept", "err", err)
			continue
		}
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(raw net.Conn) {
	defer raw.Close()
	timeout := time.Duration(s.cfg.TimeoutSeconds) * time.Second

	setDeadline := func(t time.Time) {
		_ = raw.SetDeadline(t)
	}

	setDeadline(time.Now().Add(timeout))

	fr, err := frame.NewReader(raw, s.cfg.Key)
	if err != nil {
		slog.Debug("create frame reader", "err", err)
		return
	}
	fw, err := frame.NewWriter(bufio.NewWriterSize(raw, frame.BufSize), s.cfg.Key)
	if err != nil {
		slog.Debug("create frame writer", "err", err)
		return
	}

	// First frame contains the target address as a plain "host:port" string.
	addrBytes, err := fr.ReadMsg()
	if err != nil {
		slog.Debug("read target addr", "remote", raw.RemoteAddr(), "err", err)
		return
	}
	target := string(addrBytes)
	slog.Info("connect", "client", raw.RemoteAddr(), "target", target)

	dst, err := net.DialTimeout("tcp", target, timeout)
	if err != nil {
		slog.Warn("dial target", "target", target, "err", err)
		return
	}
	defer dst.Close()

	// Reset the deadline for the data phase — each half-pipe manages its own.
	setDeadline(time.Time{})

	errc := make(chan error, 2)

	// Encrypted client → plaintext target
	go func() {
		errc <- pumpDecrypt(dst, fr, raw, timeout)
	}()

	// Plaintext target → encrypted client
	go func() {
		errc <- pumpEncrypt(fw, dst, raw, timeout)
	}()

	// Wait for either direction to finish (or fail), then close both ends.
	<-errc
}

// pumpDecrypt reads encrypted frames from src and writes plain bytes to dst.
func pumpDecrypt(dst net.Conn, fr *frame.Reader, src net.Conn, timeout time.Duration) error {
	for {
		_ = src.SetReadDeadline(time.Now().Add(timeout))
		data, err := fr.ReadMsg()
		if err != nil {
			slog.Error("read encrypted frame", "err", err)
			return err
		}
		_ = dst.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := dst.Write(data); err != nil {
			slog.Error("write to target", "err", err)
			return err
		}
	}
}

// pumpEncrypt reads plain bytes from src and writes encrypted frames to dst.
func pumpEncrypt(fw *frame.Writer, src net.Conn, dst net.Conn, timeout time.Duration) error {
	buf := make([]byte, 32*1024)
	for {
		_ = src.SetReadDeadline(time.Now().Add(timeout))
		n, err := src.Read(buf)
		if n > 0 {
			_ = dst.SetWriteDeadline(time.Now().Add(timeout))
			if werr := fw.WriteMsg(buf[:n]); werr != nil {
				slog.Error("write encrypted frame", "err", werr)
				return werr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			slog.Error("read from target", "err", err)
			return err
		}
	}
}
