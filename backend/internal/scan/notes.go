package scan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/trick77/maloney/internal/files"
	"github.com/trick77/maloney/internal/forge"
	"github.com/trick77/maloney/internal/gitrepo"
	"github.com/trick77/maloney/internal/prompts"
)

// NotesPath is the file a team tells the scanner in what the code does not
// show: what is exposed, what stands in front of the service, which data is
// sensitive. A docs file to files.Classify, so it is never scanned as code.
const NotesPath = forge.MarkerDir + "context.md"

// MaxNotes is the most characters of the team notes a prompt shows.
const MaxNotes = 2000

// Notes are a repository's team notes, cleaned and cut (NewNotes); the zero
// value is none. Untrusted: whoever can commit to the repository wrote them.
// Their text belongs in a prompt only, never in the database or a log.
type Notes struct {
	text string
	cut  bool
}

// ReadNotes reads the team notes from the tree the scan reads. A file that is
// absent, no regular file, binary, too large or unreadable is no notes; a ctx
// that ended or a broken source (gitrepo.ErrReaderBroken) is an error, as it
// says nothing about the file.
func ReadNotes(ctx context.Context, src files.Source) (Notes, error) {
	text, err := readText(ctx, src, NotesPath)
	switch {
	case err == nil:
		return NewNotes(text), nil
	case ctx.Err() != nil:
		return Notes{}, fmt.Errorf("team notes: %w", ctx.Err())
	case errors.Is(err, gitrepo.ErrReaderBroken):
		return Notes{}, fmt.Errorf("team notes: %w", err)
	}
	return Notes{}, nil
}

// NewNotes is text as team notes: without control, bidi and other invisible
// characters (Clean, isHidden), every line break a newline, cut to MaxNotes
// characters.
func NewNotes(text string) Notes {
	const lineSep, paraSep = 0x2028, 0x2029
	text = strings.TrimSpace(strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r == lineSep || r == paraSep:
			return '\n'
		case isHidden(r):
			return -1
		}
		return r
	}, Clean(text)))
	if utf8.RuneCountInString(text) <= MaxNotes {
		return Notes{text: text}
	}
	return Notes{text: strings.TrimSpace(string([]rune(text)[:MaxNotes])), cut: true}
}

// None reports whether there are no notes.
func (n Notes) None() bool { return n.text == "" }

// Len is the characters shown.
func (n Notes) Len() int { return utf8.RuneCountInString(n.text) }

// Cut reports whether the file had more.
func (n Notes) Cut() bool { return n.cut }

// section is the notes as a prompt shows them, "" for none. Every line of
// them starts with "> ", so no text of theirs can pass for a heading, a file
// or the end of the notes; that they were cut is said outside the quote,
// where they cannot say it.
func (n Notes) section() string {
	if n.None() {
		return ""
	}
	lead := "The repository's `" + NotesPath + "`"
	if n.cut {
		lead += fmt.Sprintf(", cut to its first %d characters", MaxNotes)
	}
	return prompts.Section(prompts.NotesHeading, lead+":\n\n> "+strings.ReplaceAll(n.text, "\n", "\n> "))
}

// rules is a prompt's section on how to read the notes, "" without any.
func (n Notes) rules(section string) string {
	if n.None() {
		return ""
	}
	return section
}
