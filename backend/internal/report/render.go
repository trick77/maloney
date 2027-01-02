package report

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

// The replies that mute a finding, as a false positive or as an accepted
// risk: one fixed phrase each per team language, as the finding's comment and
// the PR description spell it. MuteReply accepts either language, whatever
// the team's: a reviewer may answer in the other one. "accepted" alone is no
// phrase: "accepted: we fix it tomorrow" accepts the finding, not the risk.
const (
	MutePhraseDE   = "Fehlalarm"
	MutePhraseEN   = "false positive"
	AcceptPhraseDE = "Risiko akzeptiert"
	AcceptPhraseEN = "risk accepted"
)

// MutePhrase is the phrase the comments of a team in lang ask for.
func MutePhrase(lang config.Lang) string {
	if lang == config.EN {
		return MutePhraseEN
	}
	return MutePhraseDE
}

// AcceptPhrase is the phrase a team in lang accepts a finding's risk with.
func AcceptPhrase(lang config.Lang) string {
	if lang == config.EN {
		return AcceptPhraseEN
	}
	return AcceptPhraseDE
}

// maxMuteReason is the characters of a mute's reason that are kept.
const maxMuteReason = 500

// MuteReply reports whether a reply's text mutes the finding, as what
// (store.MuteFalsePositive, store.MuteAcceptedRisk) and the reason it gives.
// A mute is either language's phrase, ignoring case and surrounding
// whitespace, a colon and the reason, which is the rest of the reply: cleaned
// (scan.Clean), trimmed, cut at maxMuteReason. The false positive phrase also
// mutes alone, with or without one trailing period; an accepted risk needs its
// reason. Nothing fuzzier: a reply that discusses whether the finding is a
// false positive must not mute it, and a colon with nothing after it is a
// reply not finished.
func MuteReply(text string) (kind, reason string, mute bool) {
	t := strings.TrimSpace(text)
	if muteKind(strings.TrimSpace(strings.TrimSuffix(t, "."))) == store.MuteFalsePositive {
		return store.MuteFalsePositive, "", true
	}
	phrase, rest, _ := strings.Cut(t, ":")
	if kind = muteKind(phrase); kind == "" {
		return "", "", false
	}
	reason = strings.TrimSpace(scan.Clean(rest))
	if r := []rune(reason); len(r) > maxMuteReason {
		reason = strings.TrimSpace(string(r[:maxMuteReason]))
	}
	if reason == "" || kind == store.MuteAcceptedRisk && !saysWhy(reason) {
		return "", "", false
	}
	return kind, reason, true
}

// The placeholders for the reason in the texts.
const (
	reasonPlaceholderDE = "<Begründung>"
	reasonPlaceholderEN = "<reason>"
)

// saysWhy reports whether reason is more than punctuation or the placeholder
// copied from the bot's own text.
func saysWhy(reason string) bool {
	return !strings.EqualFold(reason, reasonPlaceholderDE) && !strings.EqualFold(reason, reasonPlaceholderEN) &&
		strings.ContainsFunc(reason, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) })
}

// muteKind is the kind of mute the phrase s gives, "" for none.
func muteKind(s string) string {
	switch {
	case strings.EqualFold(s, MutePhraseDE), strings.EqualFold(s, MutePhraseEN):
		return store.MuteFalsePositive
	case strings.EqualFold(s, AcceptPhraseDE), strings.EqualFold(s, AcceptPhraseEN):
		return store.MuteAcceptedRisk
	}
	return ""
}

// RotateSecretEN is what a hardcoded secret asks for instead of a patch, in
// the English comment and on the status page.
const RotateSecretEN = "Treat this credential as compromised: rotate it, then remove it from the code and the git history."

// texts is one language's fixed wording of the PR and its comments.
type texts struct {
	title, category, file, line, lines, view, attack, evidence, proof, masked, mute string
	// The patch proposal: its label over one line or several, the label of a
	// hint alone, what closes either, and what stands for both when the
	// finding is a secret.
	fixLine, fixLines, fixHint, fixNote, rotate string
	// The PR description: intro, the capped paragraph for a report over the
	// comment cap, the cut paragraph for a scan cut at the chunk limit, then
	// how to mute and what the PR changes.
	intro, capped, cut, rest string
	marker                   string
}

// textsOf is lang's wording; German unless the team writes English. German
// texts: Swiss spelling (never the sharp s), no gender forms.
func textsOf(lang config.Lang) texts {
	if lang == config.EN {
		return texts{
			title:    "Security scan findings %s",
			category: "Category",
			file:     "File",
			line:     "line %d",
			lines:    "lines %d-%d",
			view:     "view at commit %s",
			attack:   "Attack",
			evidence: "Evidence:",
			proof:    "The judge confirmed the finding with these lines:",
			masked:   "Lines that may hold a secret are masked.",
			mute: "False positive? Reply to this comment with exactly `%s` to mute the finding. " +
				"A reason may follow after a colon. Real, but you accept the risk? Reply with `%s: " + reasonPlaceholderEN + "`, " +
				"the reason is required and must hold no secret, commit hash or other long token. " +
				"Without a confirmation in this thread nothing was muted: reply again, editing a reply has no effect.",
			fixLine:  "Suggested change, replaces line %d at commit %s:",
			fixLines: "Suggested change, replaces lines %d–%d at commit %s:",
			fixHint:  "How to fix",
			fixNote:  "Proposed by a model, not tested: review before you apply it.",
			rotate:   RotateSecretEN,
			intro: "maloney's daily security scan found %d critical %s in this repository " +
				"(scanned commit `%s`). Each finding is a comment on this pull request.",
			capped: "This pull request holds %d of these %d findings. The rest follows in a further pull request " +
				"once this one is merged or declined; when the repository changed in the meantime, it is scanned " +
				"again instead.",
			cut: "The scan covered only part of the repository: it reached the chunk limit after %d of %d " +
				"files, the next scan goes on with the rest.",
			rest: "False positive? Reply to the finding's comment with exactly `%s`: the finding is muted " +
				"and not reported again. A reason may follow after a colon. Real, but you accept the risk? " +
				"Reply with `%s: " + reasonPlaceholderEN + "`, the reason is required; the finding is muted the same way.\n\n" +
				"This pull request changes no code: it only adds the marker file `%s`. Merging or declining " +
				"it has no other effect on the code, and declining mutes nothing. Decline it once the " +
				"findings are handled.",
			marker: "# maloney security scan\n\n" +
				"Report date: %s\n\n" +
				"This file only gives the security scan's report pull request a change; the findings are " +
				"comments on that pull request. Decline the pull request once they are handled; do not merge it.\n",
		}
	}
	return texts{
		title:    "Security-Scan-Befunde %s",
		category: "Kategorie",
		file:     "Datei",
		line:     "Zeile %d",
		lines:    "Zeilen %d-%d",
		view:     "Ansicht im Commit %s",
		attack:   "Angriff",
		evidence: "Fundstelle:",
		proof:    "Der Judge hat den Befund anhand dieser Zeilen bestätigt:",
		masked:   "Zeilen, die ein Secret enthalten könnten, sind maskiert.",
		mute: "Fehlalarm? Auf diesen Kommentar mit genau `%s` antworten, dann wird der Befund stummgeschaltet. " +
			"Nach einem Doppelpunkt kann eine Begründung folgen. Echter Befund, aber das Risiko ist akzeptiert? " +
			"Mit `%s: " + reasonPlaceholderDE + "` antworten, die Begründung ist Pflicht und darf kein Secret, keinen " +
			"Commit-Hash und kein anderes langes Token enthalten. Ohne Bestätigung in diesem Thread wurde nichts " +
			"stummgeschaltet: neu antworten, eine Antwort zu bearbeiten bewirkt nichts.",
		fixLine:  "Vorgeschlagene Änderung, ersetzt Zeile %d im Commit %s:",
		fixLines: "Vorgeschlagene Änderung, ersetzt Zeilen %d–%d im Commit %s:",
		fixHint:  "Hinweis zur Behebung",
		fixNote:  "Vorschlag eines Modells, nicht getestet: vor dem Übernehmen prüfen.",
		rotate: "Dieses Credential gilt als kompromittiert: rotieren, dann aus dem Code und der Git-History " +
			"entfernen.",
		intro: "Der tägliche Security-Scan von maloney hat in diesem Repository %d %s ergeben " +
			"(gescannter Commit `%s`). Jeder Befund ist ein Kommentar in diesem Pull Request.",
		capped: "Dieser Pull Request enthält %d dieser %d Befunde. Der Rest folgt in einem weiteren Pull Request, " +
			"sobald dieser gemergt oder abgelehnt ist; hat sich das Repository inzwischen geändert, wird es " +
			"stattdessen neu gescannt.",
		cut: "Der Scan hat nur einen Teil des Repositorys abgedeckt: Er hat das Chunk-Limit nach %d von %d " +
			"Dateien erreicht, der nächste Scan macht mit dem Rest weiter.",
		rest: "Fehlalarm? Auf den Kommentar des Befunds mit genau `%s` antworten: Der Befund wird " +
			"stummgeschaltet und nicht mehr gemeldet. Nach einem Doppelpunkt kann eine Begründung folgen. " +
			"Echter Befund, aber das Risiko ist akzeptiert? Mit `%s: " + reasonPlaceholderDE + "` antworten, die Begründung " +
			"ist Pflicht; der Befund wird genauso stummgeschaltet.\n\n" +
			"Dieser Pull Request ändert keinen Code: Er fügt nur die Markierungsdatei `%s` hinzu. Mergen " +
			"oder Ablehnen hat sonst keine Wirkung auf den Code, und Ablehnen schaltet nichts stumm. " +
			"Den Pull Request ablehnen, sobald die Befunde erledigt sind.",
		marker: "# maloney Security-Scan\n\n" +
			"Berichtsdatum: %s\n\n" +
			"Diese Datei gibt dem Pull Request des Security-Scans nur eine Änderung; die Befunde sind " +
			"Kommentare in diesem Pull Request. Den Pull Request ablehnen, sobald sie erledigt sind; nicht mergen.\n",
	}
}

// findingsWord is "critical finding(s)" in lang, for n.
func findingsWord(lang config.Lang, n int) string {
	switch {
	case lang == config.EN && n == 1:
		return "finding"
	case lang == config.EN:
		return "findings"
	case n == 1:
		return "kritischen Befund"
	}
	return "kritische Befunde"
}

// prTitle is the report PR's title for the report day.
func prTitle(lang config.Lang, date string) string {
	return fmt.Sprintf(textsOf(lang).title, date)
}

// prFacts are what the report PR's description states.
type prFacts struct {
	// Critical is the critical findings the report has to post.
	Critical int
	// Left is how many of them the PR cannot take under the comment cap;
	// above 0, the description says they follow in a further PR.
	Left int
	// Commit is the scanned commit, Marker the marker file's path.
	Commit, Marker string
	// Cut: the scan ended at the chunk limit (store.EndChunkLimit) after
	// FilesReached (scanned, skipped or read by an earlier scan) of the
	// repository's FilesTotal files.
	Cut                      bool
	FilesReached, FilesTotal int
}

// factsOf are the description's facts of scan s: critical findings to
// post, held of them in the PR.
func factsOf(s *store.Scan, critical, held int, marker string) prFacts {
	return prFacts{Critical: critical, Left: critical - held, Commit: s.CommitID, Marker: marker,
		Cut:          s.EndReason != nil && *s.EndReason == store.EndChunkLimit,
		FilesReached: s.FilesUnchanged + s.FilesScanned + s.FilesSkipped, FilesTotal: s.FilesUnchanged + s.FilesTotal}
}

// prDescription is the report PR's description: what it is, whether it
// holds only part of the findings (the comment cap), whether the scan
// covered only part of the repository, how to mute, what merging or
// declining does. Counts only, never finding text. Written once, when the
// PR opens.
func prDescription(lang config.Lang, f prFacts) string {
	tx := textsOf(lang)
	parts := []string{fmt.Sprintf(tx.intro, f.Critical, findingsWord(lang, f.Critical), shortSHA(f.Commit))}
	if f.Left > 0 {
		parts = append(parts, fmt.Sprintf(tx.capped, f.Critical-f.Left, f.Critical))
	}
	if f.Cut {
		parts = append(parts, fmt.Sprintf(tx.cut, f.FilesReached, f.FilesTotal))
	}
	parts = append(parts, fmt.Sprintf(tx.rest, MutePhrase(lang), AcceptPhrase(lang), f.Marker))
	return strings.Join(parts, "\n\n")
}

// markerContent is the marker file: fixed text, no finding details.
func markerContent(lang config.Lang, date string) []byte {
	return []byte(fmt.Sprintf(textsOf(lang).marker, date))
}

// renderComment is one finding's PR comment in lang. commit is the commit the
// finding was read at, link its line there.
//
// The finding's texts come from a model that read untrusted repository
// content, so none of it can leave the place it is put in:
//   - prose (headline, explanation, attack) goes through prose: Markdown
//     punctuation backslash-escaped, line-start block markers escaped, and
//     every word that could be a mention or an autolink (an '@', "://",
//     "www.") turned into a code span, where a forge neither links nor
//     mentions;
//   - the category and the file are code spans;
//   - evidence and proof lines are a fenced block whose fence is longer than
//     any backtick run inside, so no line can close it; lines that may hold a
//     secret are masked first (maskLine);
//   - a proposed replacement is fenced the same way and never as a
//     "suggestion", which a forge would offer to apply with a click. It is not
//     masked: one that looks like a secret is never stored. Its hint goes
//     through prose.
//
// withFix false leaves the proposal and its hint out.
func renderComment(lang config.Lang, f store.Finding, link, commit string, withFix bool) string {
	tx := textsOf(lang)
	var b strings.Builder
	b.WriteString("**" + prose(strings.Join(strings.Fields(f.Headline), " ")) + "**\n\n")

	where := fmt.Sprintf(tx.line, f.Line)
	if f.EndLine > f.Line {
		where = fmt.Sprintf(tx.lines, f.Line, f.EndLine)
	}
	b.WriteString(tx.category + ": " + codeSpan(f.Category) + "\n")
	fmt.Fprintf(&b, "%s: %s, %s ([%s](<%s>))\n\n", tx.file, codeSpan(f.File), where,
		fmt.Sprintf(tx.view, shortSHA(commit)), link)

	if s := prose(f.Explanation); s != "" {
		b.WriteString(s + "\n\n")
	}
	if s := prose(f.Attack); s != "" {
		b.WriteString(tx.attack + ": " + s + "\n\n")
	}

	fenced := func(label, body string) {
		fence := strings.Repeat("`", max(3, longestRun(body, '`')+1))
		b.WriteString(label + "\n\n" + fence + "\n" + body + "\n" + fence + "\n\n")
	}
	masked := false
	block := func(label string, lines []string) {
		out, hid := QuotedLines(lines, f.HasSecret)
		if len(out) == 0 {
			return
		}
		masked = masked || hid
		fenced(label, strings.Join(out, "\n"))
	}
	block(tx.evidence, f.Evidence)
	// A critical verdict's reason is always "critical"; its proof is what
	// the judge actually said.
	block(tx.proof, f.Proof)
	if masked {
		b.WriteString(tx.masked + "\n\n")
	}
	switch fix := FixOf(f); {
	case fix.Kind == FixRotate:
		b.WriteString(tx.rotate + "\n\n")
	case !withFix:
	case fix.Kind == store.FixProposed:
		label := fmt.Sprintf(tx.fixLine, fix.Line, shortSHA(commit))
		if fix.EndLine > fix.Line {
			label = fmt.Sprintf(tx.fixLines, fix.Line, fix.EndLine, shortSHA(commit))
		}
		fenced(label, fix.Code)
		if fix.Hint != "" {
			b.WriteString(prose(fix.Hint) + "\n\n")
		}
		b.WriteString(tx.fixNote + "\n\n")
	case fix.Kind == store.FixHintOnly:
		b.WriteString(tx.fixHint + ": " + prose(fix.Hint) + "\n\n" + tx.fixNote + "\n\n")
	}
	b.WriteString(fmt.Sprintf(tx.mute, MutePhrase(lang), AcceptPhrase(lang)) + "\n")
	return b.String()
}

// FixRotate is the Fix.Kind of a hardcoded secret: no patch revokes one.
const FixRotate = "rotate"

// Fix is what a reader is shown on how to fix a finding. Its texts are
// cleaned (scan.Clean), not escaped.
type Fix struct {
	// Kind is FixRotate, store.FixProposed, store.FixHintOnly, or "" when there
	// is nothing to show.
	Kind string
	// Code replaces the lines Line to EndLine; store.FixProposed only.
	Code          string
	Line, EndLine int
	// Hint may be "" beside Code.
	Hint string
}

// FixOf decides it for the comment and the status page alike.
func FixOf(f store.Finding) Fix {
	if f.Category == scan.CategoryHardcodedSecret {
		return Fix{Kind: FixRotate}
	}
	if f.FixStatus == nil {
		return Fix{}
	}
	hint := strings.TrimSpace(scan.Clean(f.FixHint))
	switch *f.FixStatus {
	case store.FixProposed:
		return Fix{Kind: store.FixProposed, Code: scan.Clean(f.FixReplacement), Line: f.FixLine, EndLine: f.FixEndLine, Hint: hint}
	case store.FixHintOnly:
		if hint != "" {
			return Fix{Kind: store.FixHintOnly, Hint: hint}
		}
	}
	return Fix{}
}

// QuotedLines are a finding's evidence or proof lines as they may be shown to
// a reader, in a comment or on the status page: blank ones left out, cleaned
// (scan.Clean), and masked when hasSecret says the finding holds a secret or the
// lines look like one; masked tells whether any was. They are not escaped.
func QuotedLines(lines []string, hasSecret bool) (out []string, masked bool) {
	for _, l := range lines {
		// Before the masking: a dropped character could split a secret there
		// and join it again after.
		if l = scan.Clean(l); strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	// A key on one line and its literal on the next show it only together.
	secret := hasSecret || scan.SecretLike(strings.Join(out, "\n"))
	for i, l := range out {
		if secret || scan.SecretLike(l) {
			out[i], masked = maskLine(l), true
		}
	}
	return out, masked
}

// secretMask stands in for whatever a masked line held.
const secretMask = "****"

// plainKeyRE is the left side of an assignment that names a key and holds
// no value: words, dots, dashes, spaces, the key optionally quoted. Anything
// else (a call, a comparison, a list) may carry a literal before the
// separator.
var plainKeyRE = regexp.MustCompile(`^(?:["']?[A-Za-z_$][\w.$-]*["']?\s*)+$`)

// maskLine keeps a line's indentation and its key (the plain part before the
// first '=' or ':': password, apiKey, String token) and masks the rest. A
// line with no separator or no plain key before it is masked whole: the
// scan's secret shapes say a secret is there, not where.
func maskLine(l string) string {
	indent := l[:len(l)-len(strings.TrimLeftFunc(l, unicode.IsSpace))]
	rest := l[len(indent):]
	i := strings.IndexAny(rest, "=:")
	if i <= 0 {
		return indent + secretMask
	}
	key := rest[:i]
	for i+1 < len(rest) && strings.IndexByte("=:", rest[i+1]) >= 0 {
		i++ // ":=", "=="
	}
	if !plainKeyRE.MatchString(key) || scan.SecretLike(key) || len(key) > 80 {
		return indent + secretMask
	}
	return indent + strings.TrimRight(rest[:i+1], " ") + " " + secretMask
}

// prose renders model text as inert Markdown: one output line per non-blank
// input line (a forge shows a single newline as a break), runs of blank
// lines kept as one paragraph break.
func prose(s string) string {
	var out []string
	blank := false
	for _, line := range strings.Split(scan.Clean(s), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			blank = len(out) > 0
			continue
		}
		if blank {
			out = append(out, "")
			blank = false
		}
		out = append(out, proseLine(line))
	}
	return strings.Join(out, "\n")
}

// proseLine escapes one trimmed line word by word.
func proseLine(line string) string {
	words := strings.Fields(line)
	for i, w := range words {
		if linkish(w) {
			words[i] = codeSpan(w)
			continue
		}
		words[i] = escapeInline(w)
	}
	out := strings.Join(words, " ")
	// A line starting like a block (heading, quote, list, thematic break,
	// setext underline, ordered item) gets its first character escaped;
	// the inline escapes cover '#', '>', '*', '`' and '~' already.
	if out != "" && strings.ContainsRune("-+=", rune(out[0])) {
		out = `\` + out
	}
	if j := leadingDigits(out); j > 0 && j < len(out) && (out[j] == '.' || out[j] == ')') {
		out = out[:j] + `\` + out[j:]
	}
	return out
}

// linkish is a word a forge could turn into a mention or a link.
func linkish(w string) bool {
	lw := strings.ToLower(w)
	return strings.Contains(w, "@") || strings.Contains(w, "://") || strings.Contains(lw, "www.") ||
		strings.HasPrefix(lw, "mailto:")
}

// inlineSpecial are the characters that start Markdown inline structure
// (emphasis, code, links and images by their brackets, raw HTML, entities,
// tables, strikethrough) or a block at line start (heading, quote). A
// parenthesis is no link without the brackets before it.
const inlineSpecial = "\\`*_[]<>!&|~#"

func escapeInline(w string) string {
	var b strings.Builder
	for _, r := range w {
		if strings.ContainsRune(inlineSpecial, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func leadingDigits(s string) int {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return i
}

// codeSpan is s as inline code, delimited by a backtick run longer than any
// in s; newlines become spaces (a code span is one line).
func codeSpan(s string) string {
	s = strings.Join(strings.Fields(scan.Clean(s)), " ")
	ticks := strings.Repeat("`", longestRun(s, '`')+1)
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		s = " " + s + " "
	}
	return ticks + s + ticks
}

// longestRun is the longest run of c in s.
func longestRun(s string, c byte) int {
	best, n := 0, 0
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			n++
			best = max(best, n)
		} else {
			n = 0
		}
	}
	return best
}

func shortSHA(s string) string {
	if len(s) > 10 {
		return s[:10]
	}
	return s
}
