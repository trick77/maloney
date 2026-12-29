package webhook

import "github.com/trick77/maloney/internal/config"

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
