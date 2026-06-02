// Package udpframe implements per-datagram encryption for the UDP transport.
//
// UDP datagrams already carry their own length, so there is no length prefix.
//
// Wire format (one UDP datagram):
//
//	┌──────────────────┬──────────────────────────────────────────┐
//	│   nonce  24B     │   AEAD ciphertext (tag 16B + plaintext)  │
//	└──────────────────┴──────────────────────────────────────────┘
//
// Decrypted plaintext:
//
//	┌─────────────┬────────────────────────┬──────────┬──────────────────┐
//	│ addr_len 1B │ target "host:port"     │ pad_len  │ random pad       │
//	│             │ addr_len bytes         │  2B LE   │ pad_len bytes    │
//	└─────────────┴────────────────────────┴──────────┴──────────────────┘
//
// addr_len == 0 means the datagram carries a reply (no target field needed).
//
// Like the TCP framing, every on-wire byte before the payload is either a
// random nonce or AEAD-authenticated ciphertext. There are no magic bytes.
package udpframe

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	NonceLen = chacha20poly1305.NonceSizeX // 24 bytes
	Overhead = NonceLen + 16               // nonce + AEAD tag
	MaxPad   = 255                         // keep datagrams reasonable
	// MaxPayload is the largest plaintext we will encrypt.
	// Ethernet MTU 1500 − IP 20 − UDP 8 − our overhead = ~1436B, round down.
	MaxPayload = 1400
)

// Cipher wraps a reusable XChaCha20-Poly1305 AEAD for UDP datagram encryption.
// Create once per connection with NewCipher and reuse for all datagrams.
type Cipher struct {
	aead cipher.AEAD
}

// NewCipher creates a Cipher from a 32-byte key.
func NewCipher(key []byte) (*Cipher, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}
	return &Cipher{aead: aead}, nil
}

// Seal encrypts payload with the given target address.
// target is empty for reply datagrams (server → client direction).
func (c *Cipher) Seal(target string, payload []byte) ([]byte, error) {
	if len(target) > 254 {
		return nil, fmt.Errorf("target address too long: %d bytes", len(target))
	}

	// random padding in [0, MaxPad]
	var pb [1]byte
	if _, err := rand.Read(pb[:]); err != nil {
		return nil, fmt.Errorf("rand pad len: %w", err)
	}
	padLen := int(pb[0]) % (MaxPad + 1)

	// plaintext = [addr_len][target][pad_len 2B][payload][pad]
	addrLen := len(target)
	plain := make([]byte, 1+addrLen+2+len(payload)+padLen)
	off := 0
	plain[off] = byte(addrLen)
	off++
	copy(plain[off:], target)
	off += addrLen
	binary.LittleEndian.PutUint16(plain[off:], uint16(padLen))
	off += 2
	copy(plain[off:], payload)
	off += len(payload)
	if padLen > 0 {
		if _, err := rand.Read(plain[off:]); err != nil {
			return nil, fmt.Errorf("rand pad: %w", err)
		}
	}

	nonce := make([]byte, NonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("rand nonce: %w", err)
	}

	ct := c.aead.Seal(nil, nonce, plain, nil)

	out := make([]byte, NonceLen+len(ct))
	copy(out, nonce)
	copy(out[NonceLen:], ct)
	return out, nil
}

// Open decrypts a datagram and returns target address and payload.
// target is empty for reply datagrams.
func (c *Cipher) Open(datagram []byte) (target string, payload []byte, err error) {
	minLen := NonceLen + c.aead.Overhead() + 3 // nonce + tag + addr_len + pad_len
	if len(datagram) < minLen {
		return "", nil, fmt.Errorf("datagram too short: %d bytes", len(datagram))
	}

	plain, err := c.aead.Open(nil, datagram[:NonceLen], datagram[NonceLen:], nil)
	if err != nil {
		return "", nil, fmt.Errorf("decrypt: authentication failed")
	}

	off := 0
	addrLen := int(plain[off])
	off++
	if off+addrLen+2 > len(plain) {
		return "", nil, fmt.Errorf("truncated plaintext")
	}
	if addrLen > 0 {
		target = string(plain[off : off+addrLen])
	}
	off += addrLen

	padLen := int(binary.LittleEndian.Uint16(plain[off:]))
	off += 2
	end := len(plain) - padLen
	if end < off || padLen > MaxPad {
		return "", nil, fmt.Errorf("invalid pad_len %d", padLen)
	}

	return target, plain[off:end], nil
}

// Seal encrypts payload using a one-shot key. Use Cipher.Seal for hot paths.
func Seal(key []byte, target string, payload []byte) ([]byte, error) {
	c, err := NewCipher(key)
	if err != nil {
		return nil, err
	}
	return c.Seal(target, payload)
}

// Open decrypts a datagram using a one-shot key. Use Cipher.Open for hot paths.
func Open(key, datagram []byte) (target string, payload []byte, err error) {
	c, err := NewCipher(key)
	if err != nil {
		return "", nil, err
	}
	return c.Open(datagram)
}
