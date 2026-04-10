package proxy

import (
	"encoding/binary"
	"fmt"
	"net"
)

// socks5Result is returned by negotiate to communicate status back to the caller.
type socks5Result struct {
	target string // "host:port"
}

const (
	socks5Ver            = 0x05
	socks5AuthNone       = 0x00
	socks5CmdConnect     = 0x01
	socks5CmdUDPAssociate = 0x03
	socks5AtypIPv4       = 0x01
	socks5AtypDomain     = 0x03
	socks5AtypIPv6       = 0x04
	socks5ReplyOK        = 0x00
	socks5ReplyFailed    = 0x05
)

// negotiate performs the SOCKS5 handshake and returns the target address.
// It writes the success/failure reply to conn.
func negotiate(conn net.Conn) (string, error) {
	// --- greeting ---
	// [ver, nmethods, method...]
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 3 || buf[0] != socks5Ver {
		return "", fmt.Errorf("not a SOCKS5 client")
	}
	// Accept no-auth only — no credentials stored, nothing to brute-force.
	conn.Write([]byte{socks5Ver, socks5AuthNone})

	// --- request ---
	// [ver, cmd, rsv, atyp, ...]
	n, err = conn.Read(buf)
	if err != nil || n < 7 {
		return "", fmt.Errorf("short SOCKS5 request")
	}
	if buf[0] != socks5Ver {
		return "", fmt.Errorf("unexpected SOCKS5 version in request: %d", buf[0])
	}
	if buf[1] != socks5CmdConnect {
		replyErr(conn, 0x07) // command not supported
		return "", fmt.Errorf("unsupported SOCKS5 command: 0x%02x", buf[1])
	}

	target, err := parseAddr(buf[3:n])
	if err != nil {
		replyErr(conn, 0x08) // address type not supported
		return "", err
	}
	return target, nil
}

// parseAddr decodes SOCKS5 address bytes starting at atyp and returns "host:port".
func parseAddr(b []byte) (string, error) {
	if len(b) < 1 {
		return "", fmt.Errorf("empty address")
	}
	switch b[0] {
	case socks5AtypIPv4:
		if len(b) < 7 {
			return "", fmt.Errorf("short IPv4 address")
		}
		host := net.IP(b[1:5]).String()
		port := binary.BigEndian.Uint16(b[5:7])
		return fmt.Sprintf("%s:%d", host, port), nil

	case socks5AtypDomain:
		if len(b) < 2 {
			return "", fmt.Errorf("short domain address")
		}
		l := int(b[1])
		if len(b) < 2+l+2 {
			return "", fmt.Errorf("short domain address")
		}
		host := string(b[2 : 2+l])
		port := binary.BigEndian.Uint16(b[2+l : 4+l])
		return fmt.Sprintf("%s:%d", host, port), nil

	case socks5AtypIPv6:
		if len(b) < 19 {
			return "", fmt.Errorf("short IPv6 address")
		}
		ip := net.IP(b[1:17]).String()
		port := binary.BigEndian.Uint16(b[17:19])
		return fmt.Sprintf("[%s]:%d", ip, port), nil
	}
	return "", fmt.Errorf("unknown address type: 0x%02x", b[0])
}

// socks5AuthHandshake reads the client greeting and sends method selection (no-auth).
func socks5AuthHandshake(conn net.Conn) error {
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 3 || buf[0] != socks5Ver {
		return fmt.Errorf("not a SOCKS5 client")
	}
	if _, err := conn.Write([]byte{socks5Ver, socks5AuthNone}); err != nil {
		return err
	}
	return nil
}

// socks5ReadCommand reads the SOCKS5 request after auth. For CONNECT, target is "host:port".
func socks5ReadCommand(conn net.Conn) (cmd byte, target string, err error) {
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 4 {
		return 0, "", fmt.Errorf("short SOCKS5 request")
	}
	if buf[0] != socks5Ver {
		return 0, "", fmt.Errorf("unexpected SOCKS5 version in request: %d", buf[0])
	}
	cmd = buf[1]
	switch cmd {
	case socks5CmdConnect:
		target, err = parseAddr(buf[3:n])
		if err != nil {
			replyErr(conn, 0x08)
			return cmd, "", err
		}
		return cmd, target, nil
	case socks5CmdUDPAssociate:
		return cmd, "", nil
	default:
		return cmd, "", nil
	}
}

// replyOK sends SOCKS5 success response.
func replyOK(conn net.Conn) {
	conn.Write([]byte{socks5Ver, socks5ReplyOK, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0})
}

// replyErr sends a SOCKS5 error response.
func replyErr(conn net.Conn, code byte) {
	conn.Write([]byte{socks5Ver, code, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0})
}
