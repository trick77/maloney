package webhook

import (
	"strings"

	"github.com/trick77/maloney/internal/config"
)

// The mute phrases DefaultIsMute accepts, either one whatever the team's
// language: a reviewer may answer in the other one.
const (
	mutePhraseDE = "Fehlalarm"
	mutePhraseEN = "false positive"
)

// DefaultIsMute reports whether a reply's whole text is a mute phrase: case
// ignored, surrounding whitespace trimmed, one trailing period allowed. A
// phrase inside a longer reply is no mute: a sentence discussing the finding
// must not silence it.
func DefaultIsMute(text string) bool {
	t := strings.TrimSpace(text)
	t = strings.TrimSpace(strings.TrimSuffix(t, "."))
	return strings.EqualFold(t, mutePhraseDE) || strings.EqualFold(t, mutePhraseEN)
}

// confirmation is the bot's one answer in a muted finding's thread, in the
// team's language. Fixed text, never a model call.
func confirmation(l config.Lang) string {
	if l == config.EN {
		return "Muted as a false positive. Later scans will not report this finding again " +
			"while any of the quoted lines is still in this file."
	}
	return "Als Fehlalarm stummgeschaltet. Spätere Scans melden diesen Befund nicht mehr, " +
		"solange eine der zitierten Zeilen in dieser Datei steht."
}
