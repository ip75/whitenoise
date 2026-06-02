package proxy

import (
	"bufio"
	"bytes"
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
	BufferSize     int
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

func (c *Client) bufferSize() int {
	if c.cfg.BufferSize <= 0 {
		return 32 * 1024
	}
	return c.cfg.BufferSize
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
	if err := socks5AuthHandshake(local); err != nil {
		slog.Debug("socks5 handshake", "err", err)
		return
	}
	cmd, target, err := socks5ReadCommand(local)
	if err != nil {
		slog.Debug("socks5 command", "err", err)
		return
	}
	if cmd != socks5CmdConnect {
		replyErr(local, 0x07) // command not supported
		slog.Debug("socks5 unsupported command", "cmd", cmd)
		return
	}
	c.ForwardSocks5Target(ctx, local, target, timeout)
}

// ForwardSocks5Target completes SOCKS5 for an already-parsed CONNECT target ("host:port").
func (c *Client) ForwardSocks5Target(ctx context.Context, local net.Conn, target string, timeout time.Duration) {
	// Data flow (TCP CONNECT):
	// 1) SOCKS5 client -> local SOCKS listener (this process).
	// 2) We pick outbound per client-side routing policy (block/direct/proxy).
	// 3a) block  -> return SOCKS5 error.
	// 3b) direct -> local <-> target (plain TCP).
	// 3c) proxy  -> local <-> encrypted tunnel <-> remote whitenoise server <-> target.
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		replyErr(local, socks5ReplyFailed)
		slog.Debug("split target", "target", target, "err", err)
		return
	}

	br := bufio.NewReaderSize(local, 4096)
	proto := sniffProtocolTCP(br, timeout)

	// c.cfg.Routing is CLIENT routing config only.
	// If nil, the client has no local rules and defaults to proxy path.
	// This is not related to server-side configuration.
	if c.cfg.Routing != nil {
		out, rerr := c.cfg.Routing.MatchProtocol(ctx, host, "tcp", proto)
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
			slog.Info("direct", "target", target, "protocol", proto)
			_ = local.SetDeadline(time.Time{})
			_ = remote.SetDeadline(time.Time{})

			src := io.Reader(br)
			errc := make(chan error, 2)
			go func() { errc <- c.pumpPlainFromReader(remote, src, timeout) }()
			go func() { errc <- c.pumpPlain(remote, local, timeout) }()
			<-errc
			return
		}
	}

	// Default path (no routing rules or rule resolved to proxy):
	// client -> encrypted tunnel -> remote server -> target.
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
	slog.Info("tunnel", "target", target, "protocol", proto)

	_ = local.SetDeadline(time.Time{})
	_ = remote.SetDeadline(time.Time{})

	src := io.Reader(br)
	errc := make(chan error, 2)
	go func() { errc <- c.pumpEncryptFromReader(fw, src, remote, timeout) }()
	go func() { errc <- pumpDecrypt(local, fr, remote, timeout) }()
	<-errc
}

// pumpEncryptFromReader forwards plaintext bytes from src to the encrypted frame writer.
// Used when we already have buffered bytes in src (bufio.Reader after protocol sniffing).
func (c *Client) pumpEncryptFromReader(fw *frame.Writer, src io.Reader, dst net.Conn, timeout time.Duration) error {
	buf := make([]byte, c.bufferSize())
	for {
		_ = dst.SetWriteDeadline(time.Now().Add(timeout))
		n, err := src.Read(buf)
		if n > 0 {
			if werr := fw.WriteMsg(buf[:n]); werr != nil {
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

// pumpPlainFromReader forwards plaintext bytes src -> dst.
// Variant for generic io.Reader source to preserve pre-buffered data.
func (c *Client) pumpPlainFromReader(dst net.Conn, src io.Reader, timeout time.Duration) error {
	buf := make([]byte, c.bufferSize())
	for {
		_ = dst.SetWriteDeadline(time.Now().Add(timeout))
		n, err := src.Read(buf)
		if n > 0 {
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

func sniffProtocolTCP(br *bufio.Reader, timeout time.Duration) string {
	// Minimal BitTorrent TCP handshake sniff:
	// [pstrlen=19]["BitTorrent protocol"][8 reserved][20 infohash][20 peerid]
	const pfx = "BitTorrent protocol"

	_ = timeout
	b, err := br.Peek(20)
	if err != nil || len(b) < 20 {
		return ""
	}
	if b[0] != 19 {
		return ""
	}
	if !bytes.Equal(b[1:20], []byte(pfx)) {
		return ""
	}
	return "bittorrent"
}

// pumpPlain forwards plaintext bytes between two net.Conns: src -> dst.
func (c *Client) pumpPlain(dst, src net.Conn, timeout time.Duration) error {
	buf := make([]byte, c.bufferSize())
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
