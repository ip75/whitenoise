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
	"github.com/ip75/whitenoise/internal/routing"
)

// ClientConfig holds client runtime options.
type ClientConfig struct {
	ListenAddr     string
	ServerAddr     string
	Key            []byte
	TimeoutSeconds int
	Routing        *routing.Engine
}

// Client listens for SOCKS5 CONNECT connections locally and tunnels them
// through the encrypted proxy server over TCP.
type Client struct {
	cfg ClientConfig
}

func NewClient(cfg ClientConfig) *Client {
	return &Client{cfg: cfg}
}

// Run starts the local SOCKS5 listener and blocks until ctx is cancelled.
func (c *Client) Run(ctx context.Context) error {
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", c.cfg.ListenAddr)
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
				return nil
			}
			slog.Warn("accept", "err", err)
			continue
		}
		go c.handleConn(ctx, conn)
	}
}

func (c *Client) handleConn(ctx context.Context, local net.Conn) {
	defer local.Close()
	timeout := time.Duration(c.cfg.TimeoutSeconds) * time.Second
	_ = local.SetDeadline(time.Now().Add(timeout))
	c.serveSocks5Conn(ctx, local, timeout)
}

// serveSocks5Conn performs SOCKS5 negotiation then forwards the CONNECT.
func (c *Client) serveSocks5Conn(ctx context.Context, local net.Conn, timeout time.Duration) {
	target, err := negotiate(local)
	if err != nil {
		slog.Debug("socks5 negotiate", "err", err)
		return
	}
	c.ForwardSocks5Target(ctx, local, target, timeout)
}

// ForwardSocks5Target completes SOCKS5 for an already-parsed CONNECT target ("host:port").
func (c *Client) ForwardSocks5Target(ctx context.Context, local net.Conn, target string, timeout time.Duration) {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		replyErr(local, socks5ReplyFailed)
		slog.Debug("split target", "target", target, "err", err)
		return
	}

	if c.cfg.Routing != nil {
		out, rerr := c.cfg.Routing.Match(ctx, host, "tcp")
		if rerr != nil {
			slog.Warn("routing", "target", target, "err", rerr)
			replyErr(local, socks5ReplyFailed)
			return
		}
		switch out {
		case routing.Block:
			replyErr(local, 0x02)
			slog.Debug("route block", "target", target)
			return
		case routing.Direct:
			remote, derr := net.DialTimeout("tcp", target, timeout)
			if derr != nil {
				replyErr(local, socks5ReplyFailed)
				slog.Warn("direct dial", "target", target, "err", derr)
				return
			}
			defer remote.Close()
			replyOK(local)
			slog.Info("direct", "target", target)
			_ = local.SetDeadline(time.Time{})
			_ = remote.SetDeadline(time.Time{})
			errc := make(chan error, 2)
			go func() { errc <- pumpPlain(local, remote, timeout) }()
			go func() { errc <- pumpPlain(remote, local, timeout) }()
			<-errc
			return
		}
	}

	remote, err := net.DialTimeout("tcp", c.cfg.ServerAddr, timeout)
	if err != nil {
		replyErr(local, socks5ReplyFailed)
		slog.Warn("dial server", "server", c.cfg.ServerAddr, "err", err)
		return
	}
	defer remote.Close()

	fw, err := frame.NewWriter(bufio.NewWriterSize(remote, frame.BufSize), c.cfg.Key)
	if err != nil {
		replyErr(local, socks5ReplyFailed)
		return
	}
	fr, err := frame.NewReader(remote, c.cfg.Key)
	if err != nil {
		replyErr(local, socks5ReplyFailed)
		return
	}

	// First encrypted frame carries the target address.
	_ = remote.SetDeadline(time.Now().Add(timeout))
	if err := fw.WriteMsg([]byte(target)); err != nil {
		replyErr(local, socks5ReplyFailed)
		slog.Warn("send target", "target", target, "err", err)
		return
	}

	replyOK(local)
	slog.Info("tunnel", "target", target)

	_ = local.SetDeadline(time.Time{})
	_ = remote.SetDeadline(time.Time{})

	errc := make(chan error, 2)
	go func() { errc <- pumpEncrypt(fw, local, remote, timeout) }()
	go func() { errc <- pumpDecrypt(local, fr, remote, timeout) }()
	<-errc
}

func pumpPlain(dst, src net.Conn, timeout time.Duration) error {
	buf := make([]byte, 32*1024)
	for {
		_ = src.SetReadDeadline(time.Now().Add(timeout))
		n, err := src.Read(buf)
		if n > 0 {
			_ = dst.SetWriteDeadline(time.Now().Add(timeout))
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}
