package webhook

import (
	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/store"
)

// confirmation is the bot's one answer in a muted finding's thread, in the
// team's language, for the kind of mute the reply gave. Fixed text, never a
// model call.
func confirmation(l config.Lang, kind string) string {
	if l == config.EN {
		as := "Muted as a false positive."
		if kind == store.MuteAcceptedRisk {
			as = "Muted as an accepted risk."
		}
		return as + " Later scans will not report this finding again " +
			"while any of the quoted lines is still in this file."
	}
	as := "Als Fehlalarm stummgeschaltet."
	if kind == store.MuteAcceptedRisk {
		as = "Als akzeptiertes Risiko stummgeschaltet."
	}
	return as + " Spätere Scans melden diesen Befund nicht mehr, " +
		"solange eine der zitierten Zeilen in dieser Datei steht."
}
