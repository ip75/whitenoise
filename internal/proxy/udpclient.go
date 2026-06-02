package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/ip75/whitenoise/internal/routing"
	"github.com/ip75/whitenoise/internal/udpframe"
)

// UDPClient listens for SOCKS5 UDP ASSOCIATE requests and tunnels UDP
// datagrams through the encrypted proxy server.
//
// SOCKS5 UDP flow:
//  1. Client sends TCP CONNECT with cmd=UDP_ASSOCIATE (0x03).
//  2. We open a local UDP relay socket and reply with its address.
//  3. Client sends UDP packets to that relay socket in SOCKS5 UDP format.
//  4. We strip the SOCKS5 header, encrypt, forward to the server.
//  5. Server sends back encrypted replies; we re-wrap and send to client.
type UDPClient struct {
	cfg ClientConfig
}

func NewUDPClient(cfg ClientConfig) *UDPClient {
	return &UDPClient{cfg: cfg}
}

// Run starts the SOCKS5 TCP listener and blocks until ctx is cancelled.
// TCP is only used for SOCKS5 control (UDP ASSOCIATE handshake); actual
// data flows over UDP.
func (c *UDPClient) Run(ctx context.Context) error {
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", c.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	slog.Info("udp client socks5 listening", "addr", c.cfg.ListenAddr)

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			slog.Warn("accept", "err", err)
			continue
		}
		go c.handleTCP(ctx, conn)
	}
}

// handleTCP processes a SOCKS5 control connection.
func (c *UDPClient) handleTCP(ctx context.Context, tcp net.Conn) {
	defer tcp.Close()
	timeout := time.Duration(c.cfg.TimeoutSeconds) * time.Second
	_ = tcp.SetDeadline(time.Now().Add(timeout))

	if err := socks5AuthHandshake(tcp); err != nil {
		slog.Debug("socks5 handshake", "err", err)
		return
	}

	cmd, target, err := socks5ReadCommand(tcp)
	if err != nil {
		slog.Debug("socks5 command", "err", err)
		return
	}

	switch cmd {
	case socks5CmdConnect:
		c.handleTCPConnect(ctx, tcp, timeout, target)

	case socks5CmdUDPAssociate:
		c.handleUDPAssociate(ctx, tcp, timeout)

	default:
		replyErr(tcp, 0x07) // command not supported
	}
}

// handleTCPConnect handles a regular SOCKS5 CONNECT via the TCP proxy path.
func (c *UDPClient) handleTCPConnect(ctx context.Context, tcp net.Conn, timeout time.Duration, target string) {
	cli := NewClient(c.cfg)
	cli.ForwardSocks5Target(ctx, tcp, target, timeout)
}

// handleUDPAssociate opens a local UDP relay socket, replies to the SOCKS5
// client, then pumps datagrams between the client and the remote server.
func (c *UDPClient) handleUDPAssociate(ctx context.Context, tcp net.Conn, timeout time.Duration) {
	// Bind a local UDP socket for the relay.
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		replyErr(tcp, socks5ReplyFailed)
		slog.Warn("udp relay listen", "err", err)
		return
	}
	defer relay.Close()

	relayAddr := relay.LocalAddr().(*net.UDPAddr)

	// SOCKS5 success reply: [ver, rep, rsv, atyp=IPv4, ip(4), port(2)]
	reply := make([]byte, 10)
	reply[0] = socks5Ver
	reply[1] = socks5ReplyOK
	reply[3] = socks5AtypIPv4
	copy(reply[4:8], relayAddr.IP.To4())
	binary.BigEndian.PutUint16(reply[8:], uint16(relayAddr.Port))
	if _, err := tcp.Write(reply); err != nil {
		return
	}

	// TCP control connection must stay alive; close relay when it drops.
	go func() {
		buf := make([]byte, 1)
		tcp.Read(buf) // blocks until client closes or error
		relay.Close()
	}()

	// Resolve the server address once.
	serverAddr, err := net.ResolveUDPAddr("udp", c.cfg.ServerAddr)
	if err != nil {
		slog.Warn("resolve server", "err", err)
		return
	}

	slog.Info("udp associate ready", "relay", relayAddr)

	// Track the SOCKS5 client address (set on first datagram).
	var (
		clientAddr *net.UDPAddr
		clientMu   sync.Mutex
	)

	// Server → client pump.
	go func() {
		buf := make([]byte, udpBufSize)
		for {
			_ = relay.SetReadDeadline(time.Now().Add(timeout))
			n, from, err := relay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			// Packets from the server come encrypted; from the SOCKS5 client
			// they come in SOCKS5 UDP format. Direct-target replies come plain.
			// Distinguish by source address.
			if from.String() == serverAddr.String() {
				_, payload, err := udpframe.Open(c.cfg.Key, buf[:n])
				if err != nil {
					slog.Debug("udp open server reply", "err", err)
					continue
				}
				clientMu.Lock()
				ca := clientAddr
				clientMu.Unlock()
				if ca == nil {
					continue
				}
				wrapped := socks5UDPWrap(payload)
				_, _ = relay.WriteToUDP(wrapped, ca)
			} else {
				// Reply from a direct target — wrap in SOCKS5 UDP and forward to client.
				clientMu.Lock()
				ca := clientAddr
				clientMu.Unlock()
				if ca == nil {
					continue
				}
				wrapped := socks5UDPWrap(buf[:n])
				_, _ = relay.WriteToUDP(wrapped, ca)
				slog.Debug("udp direct reply", "from", from)
			}
		}
	}()

	// Client → server pump.
	buf := make([]byte, udpBufSize)
	for {
		_ = relay.SetReadDeadline(time.Now().Add(timeout))
		n, from, err := relay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if from.String() == serverAddr.String() {
			continue // handled by the goroutine above
		}

		clientMu.Lock()
		if clientAddr == nil {
			clientAddr = from
		}
		clientMu.Unlock()

		target, payload, err := socks5UDPUnwrap(buf[:n])
		if err != nil {
			slog.Debug("socks5 udp unwrap", "err", err)
			continue
		}

		if c.cfg.Routing != nil {
			host, _, splitErr := net.SplitHostPort(target)
			if splitErr == nil {
				out, rerr := c.cfg.Routing.Match(ctx, host, "udp")
				if rerr != nil {
					slog.Warn("udp routing", "target", target, "err", rerr)
					continue
				}
				switch out {
				case routing.Block:
					slog.Debug("udp block", "target", target)
					continue
				case routing.Direct:
					targetAddr, rerr := net.ResolveUDPAddr("udp", target)
					if rerr != nil {
						slog.Warn("udp direct resolve", "target", target, "err", rerr)
						continue
					}
					_ = relay.SetWriteDeadline(time.Now().Add(timeout))
					if _, werr := relay.WriteToUDP(socks5UDPWrap(payload), targetAddr); werr != nil {
						slog.Warn("udp direct write", "target", target, "err", werr)
					}
					slog.Debug("udp direct", "target", target)
					continue
				}
			}
		}

		enc, err := udpframe.Seal(c.cfg.Key, target, payload)
		if err != nil {
			slog.Warn("udp seal", "err", err)
			continue
		}
		_ = relay.SetWriteDeadline(time.Now().Add(timeout))
		_, _ = relay.WriteToUDP(enc, serverAddr)
	}
}

// ---------- helpers ----------

// socks5UDPUnwrap strips the SOCKS5 UDP header and returns (target, payload).
//
//	[2B RSV][1B FRAG][atyp][addr][port][data]
func socks5UDPUnwrap(b []byte) (target string, payload []byte, err error) {
	if len(b) < 7 {
		return "", nil, fmt.Errorf("udp packet too short")
	}
	// RSV must be 0x0000; FRAG must be 0 (no fragmentation support).
	if b[2] != 0 {
		return "", nil, fmt.Errorf("udp fragmentation not supported")
	}
	addr, off, err := parseSocks5Addr(b[3:])
	if err != nil {
		return "", nil, err
	}
	return addr, b[3+off:], nil
}

// socks5UDPWrap wraps payload in a minimal SOCKS5 UDP header (IPv4 0.0.0.0:0).
func socks5UDPWrap(payload []byte) []byte {
	// [RSV 2B][FRAG 1B][atyp 1B][ip 4B][port 2B][payload]
	out := make([]byte, 10+len(payload))
	out[3] = socks5AtypIPv4 // 0x01
	copy(out[10:], payload)
	return out
}

// parseSocks5Addr parses an address from SOCKS5 format starting at b[0]=atyp.
// Returns "host:port" and the number of bytes consumed.
func parseSocks5Addr(b []byte) (string, int, error) {
	if len(b) < 1 {
		return "", 0, fmt.Errorf("empty addr")
	}
	switch b[0] {
	case socks5AtypIPv4:
		if len(b) < 7 {
			return "", 0, fmt.Errorf("short IPv4")
		}
		host := net.IP(b[1:5]).String()
		port := binary.BigEndian.Uint16(b[5:7])
		return fmt.Sprintf("%s:%d", host, port), 7, nil

	case socks5AtypDomain:
		if len(b) < 2 {
			return "", 0, fmt.Errorf("short domain")
		}
		l := int(b[1])
		if len(b) < 2+l+2 {
			return "", 0, fmt.Errorf("short domain addr")
		}
		host := string(b[2 : 2+l])
		port := binary.BigEndian.Uint16(b[2+l : 4+l])
		return fmt.Sprintf("%s:%d", host, port), 4 + l, nil

	case socks5AtypIPv6:
		if len(b) < 19 {
			return "", 0, fmt.Errorf("short IPv6")
		}
		ip := net.IP(b[1:17]).String()
		port := binary.BigEndian.Uint16(b[17:19])
		return fmt.Sprintf("[%s]:%d", ip, port), 19, nil
	}
	return "", 0, fmt.Errorf("unknown atyp 0x%02x", b[0])
}
