package cmd

import "fmt"

// parseKey decodes a 64-char hex string into a 32-byte PSK.
func parseKey(s string) ([]byte, error) {
	if len(s) != 64 {
		return nil, fmt.Errorf("key must be 64 hex chars (32 bytes); run 'whitenoise genkey' to generate one")
	}
	key := make([]byte, 32)
	for i := range 32 {
		hi := fromHexChar(s[i*2])
		lo := fromHexChar(s[i*2+1])
		if hi == 255 || lo == 255 {
			return nil, fmt.Errorf("invalid hex char at position %d", i*2)
		}
		key[i] = hi<<4 | lo
	}
	return key, nil
}

func fromHexChar(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	default:
		return 255
	}
}
