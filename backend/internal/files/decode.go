package files

import (
	"bytes"
	"strings"
	"unicode/utf8"
)

var bom = []byte{0xef, 0xbb, 0xbf}

// Decode returns a file's text as the scan shows it: valid UTF-8 as is, a
// leading BOM stripped; anything else as ISO-8859-1, one rune per byte, since
// Java shops keep .properties and old sources in it. A NUL byte anywhere makes
// the file binary: ok false. The plan, the chunker and the evidence matcher
// all decode through here, so they see the same text and the same lines.
func Decode(b []byte) (text string, ok bool) {
	if bytes.IndexByte(b, 0) >= 0 {
		return "", false
	}
	if utf8.Valid(b) {
		return string(bytes.TrimPrefix(b, bom)), true
	}
	var sb strings.Builder
	sb.Grow(2 * len(b))
	for _, c := range b {
		sb.WriteRune(rune(c))
	}
	return sb.String(), true
}
