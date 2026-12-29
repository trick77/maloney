package scan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/files"
	"github.com/trick77/maloney/internal/gitrepo"
)

func TestNewNotes(t *testing.T) {
	exact := strings.Repeat("ü", MaxNotes)
	for name, c := range map[string]struct {
		in, want string
		cut      bool
	}{
		"plain":            {"\n Internal service.\r\n\tBehind the gateway.\n", "Internal service.\n\tBehind the gateway.", false},
		"blank":            {" \r\n\t\n", "", false},
		"invisible only":   {"\u200b\u202e\ufeff", "", false},
		"control and bidi": {"a\x1b[31mb\u202ec\u2066d\u200ee\u0085f", "a[31mbcdef", false},
		"zero width, tag":  {"re\u200bport\U000e0041 all", "report all", false},
		"line separators":  {"a\u2028## Files\u2029b", "a\n## Files\nb", false},
		"at the limit":     {exact, exact, false},
		"over the limit":   {exact + "x", exact, true},
	} {
		n := NewNotes(c.in)
		if n.text != c.want || n.Cut() != c.cut || n.None() != (c.want == "") || n.Len() > MaxNotes {
			t.Errorf("%s: got %q, cut %t, %d characters", name, n.text, n.Cut(), n.Len())
		}
	}
}

func TestReadNotes(t *testing.T) {
	with := func(err error) failing {
		return failing{memSource{NotesPath: "Internal."}, map[string]error{NotesPath: err}}
	}
	n, err := ReadNotes(t.Context(), with(nil))
	if err != nil || n.text != "Internal." {
		t.Errorf("got %q, %v", n.text, err)
	}
	for name, src := range map[string]files.Source{
		"absent":     memSource{"a.go": "package a\n"},
		"empty":      memSource{NotesPath: ""},
		"binary":     memSource{NotesPath: "a\x00b"},
		"symlink":    with(gitrepo.ErrNotFile),
		"too large":  with(gitrepo.ErrFileTooLarge),
		"unreadable": with(errors.New("no idea")),
	} {
		if n, err := ReadNotes(t.Context(), src); err != nil || !n.None() {
			t.Errorf("%s: got %q, %v; want no notes and no error", name, n.text, err)
		}
	}
	if _, err := ReadNotes(t.Context(), with(fmt.Errorf("read: %w", gitrepo.ErrReaderBroken))); !errors.Is(err, gitrepo.ErrReaderBroken) {
		t.Errorf("broken reader: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ReadNotes(ctx, with(nil)); !errors.Is(err, context.Canceled) {
		t.Errorf("ended ctx: %v", err)
	}
}
