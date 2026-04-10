// Stream reader for v2ray/xray .dat geo files.
// Derived from Xray-core infra/conf/router.go (find, decodeVarint), MPL-2.0.
// Upstream: https://github.com/XTLS/Xray-core
package geodata

import (
	"bufio"
	"io"
)

func decodeVarint(r *bufio.Reader) (uint64, error) {
	var x uint64
	for shift := uint(0); shift < 64; shift += 7 {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		x |= (uint64(b) & 0x7F) << shift
		if (b & 0x80) == 0 {
			return x, nil
		}
	}
	return 0, io.ErrUnexpectedEOF
}

// FindEntry scans r for a record whose embedded country/tag matches code (ASCII, e.g. "RU", "GOOGLE").
// It returns the full record payload (same bytes Xray passes to proto.Unmarshal) or nil.
func FindEntry(r io.Reader, code []byte) ([]byte, error) {
	codeL := len(code)
	if codeL == 0 {
		return nil, io.EOF
	}

	br := bufio.NewReaderSize(r, 64*1024)
	need := 2 + codeL
	prefixBuf := make([]byte, need)

	for {
		if _, err := br.ReadByte(); err != nil {
			return nil, err
		}

		x, err := decodeVarint(br)
		if err != nil {
			return nil, err
		}
		bodyL := int(x)
		if bodyL <= 0 {
			return nil, io.ErrUnexpectedEOF
		}

		prefixL := bodyL
		if prefixL > need {
			prefixL = need
		}
		prefix := prefixBuf[:prefixL]
		if _, err := io.ReadFull(br, prefix); err != nil {
			return nil, err
		}

		match := false
		if bodyL >= need {
			if int(prefix[1]) == codeL && string(prefix[2:need]) == string(code) {
				match = true
			}
		}

		remain := bodyL - prefixL
		if match {
			out := make([]byte, bodyL)
			copy(out, prefix)
			if remain > 0 {
				if _, err := io.ReadFull(br, out[prefixL:]); err != nil {
					return nil, err
				}
			}
			return out, nil
		}

		if remain > 0 {
			if _, err := br.Discard(remain); err != nil {
				return nil, err
			}
		}
	}
}
