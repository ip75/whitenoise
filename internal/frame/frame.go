// Package frame implements the wire framing layer.
//
// Wire format (per frame, over a TCP stream):
//
//	┌──────────────┬─────────────────────┬─────────────────────────────────┐
//	│ total_len 4B │     nonce 24B        │  AEAD ciphertext                │
//	│  big-endian  │  random, per frame   │  tag (16B) + plaintext          │
//	└──────────────┴─────────────────────┴─────────────────────────────────┘
//
// Decrypted plaintext layout:
//
//	┌──────────────┬──────────────────────┬──────────────────────────────┐
//	│ pad_len  2B  │       payload        │  random padding (pad_len B)  │
//	│ little-end   │                      │                              │
//	└──────────────┴──────────────────────┴──────────────────────────────┘
//
// Every field before the payload is random from an observer's perspective.
// There are no magic bytes, version fields, or fixed-length headers that
// could serve as a DPI fingerprint.
package frame

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	nonceLen = chacha20poly1305.NonceSizeX // 24 bytes
	maxPad   = 511                         // max random padding per frame
	maxFrame = 1 << 20                     // 1 MiB upper bound — sanity check
	BufSize  = 64 * 1024                   // recommended bufio buffer size
)

// Writer wraps an io.Writer and sends encrypted, padded frames.
// Use bufio.NewWriterSize(w, BufSize) as the underlying writer for efficiency.
type Writer struct {
	w    *bufio.Writer
	aead interface {
		Seal(dst, nonce, plaintext, additionalData []byte) []byte
		NonceSize() int
		Overhead() int
	}
}

// NewWriter creates a Writer. w should already be buffered.
func NewWriter(w *bufio.Writer, key []byte) (*Writer, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}
	return &Writer{w: w, aead: aead}, nil
}

// WriteMsg encrypts data and flushes exactly one frame.
func (fw *Writer) WriteMsg(data []byte) error {
	// random padding in [0, maxPad]
	var pb [2]byte
	if _, err := rand.Read(pb[:]); err != nil {
		return fmt.Errorf("rand pad len: %w", err)
	}
	padLen := int(binary.LittleEndian.Uint16(pb[:])) % (maxPad + 1)

	// plaintext = [2B pad_len LE] [data] [random pad]
	plain := make([]byte, 2+len(data)+padLen)
	binary.LittleEndian.PutUint16(plain, uint16(padLen))
	copy(plain[2:], data)
	if padLen > 0 {
		if _, err := rand.Read(plain[2+len(data):]); err != nil {
			return fmt.Errorf("rand pad: %w", err)
		}
	}

	// fresh nonce every frame
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("rand nonce: %w", err)
	}

	ct := fw.aead.Seal(nil, nonce, plain, nil)

	// wire: [4B total] [nonce] [ct]
	total := uint32(nonceLen + len(ct))
	if err := binary.Write(fw.w, binary.BigEndian, total); err != nil {
		return fmt.Errorf("write header: %w", err)
	}
	if _, err := fw.w.Write(nonce); err != nil {
		return fmt.Errorf("write nonce: %w", err)
	}
	if _, err := fw.w.Write(ct); err != nil {
		return fmt.Errorf("write ciphertext: %w", err)
	}
	return fw.w.Flush()
}

// Reader wraps an io.Reader and reads encrypted frames.
type Reader struct {
	r    io.Reader
	aead interface {
		Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
		NonceSize() int
		Overhead() int
	}
	overhead int
}

// NewReader creates a Reader.
func NewReader(r io.Reader, key []byte) (*Reader, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}
	return &Reader{r: r, aead: aead, overhead: aead.Overhead()}, nil
}

// ReadMsg reads and decrypts exactly one frame, returning the payload.
func (fr *Reader) ReadMsg() ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(fr.r, hdr[:]); err != nil {
		return nil, err // EOF or connection closed — callers handle this
	}

	total := int(binary.BigEndian.Uint32(hdr[:]))
	minSize := nonceLen + fr.overhead + 2 // nonce + AEAD tag + pad_len field
	if total < minSize || total > maxFrame {
		return nil, fmt.Errorf("frame size %d out of bounds [%d, %d]", total, minSize, maxFrame)
	}

	buf := make([]byte, total)
	if _, err := io.ReadFull(fr.r, buf); err != nil {
		return nil, fmt.Errorf("read frame body: %w", err)
	}

	plain, err := fr.aead.Open(nil, buf[:nonceLen], buf[nonceLen:], nil)
	if err != nil {
		// Do not leak details — wrong key and bit-flip look identical.
		return nil, fmt.Errorf("decrypt: authentication failed")
	}

	padLen := int(binary.LittleEndian.Uint16(plain))
	end := len(plain) - padLen
	if end < 2 || padLen > maxPad {
		return nil, fmt.Errorf("invalid pad_len %d", padLen)
	}
	return plain[2:end], nil
}
