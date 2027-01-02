package report

import (
	"slices"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/store"
)

const commit = "0123456789abcdef0123456789abcdef01234567"

func sampleFinding() store.Finding {
	f := finding(1, "src/main/java/app/UserRepository.java", "SQL injection in user lookup",
		`String q = "SELECT * FROM users WHERE id = " + id;`)
	f.Line, f.EndLine = 42, 44
	f.Explanation = "The id request parameter is concatenated into the SQL string and run with Statement.executeQuery.\n" +
		"No validation happens on the way from the controller."
	f.Attack = "GET /users?id=1 OR 1=1 returns every user."
	f.Proof = []string{`@GetMapping("/users")`, `return repo.find(request.getParameter("id"));`}
	return f
}

func TestCommentGolden(t *testing.T) {
	f := sampleFinding()
	link := newFakeBB().BrowseURL("P", "r", f.File, commit, f.Line)
	golden(t, "comment_de.golden", renderComment(config.DE, f, link, commit, true))
	golden(t, "comment_en.golden", renderComment(config.EN, f, link, commit, true))

	f = withFix(f, store.FixProposed, "", sampleCode, "Bind the id as a parameter.")
	golden(t, "comment_fix_de.golden", renderComment(config.DE, f, link, commit, true))
	golden(t, "comment_fix_en.golden", renderComment(config.EN, f, link, commit, true))
}

const sampleCode = "PreparedStatement st = c.prepareStatement(SQL);\n\n\tst.setString(1, id);"

// withFix is f with a fix over its lines 42 to 44.
func withFix(f store.Finding, status, reason, code, hint string) store.Finding {
	f.FixStatus, f.FixReason, f.FixReplacement, f.FixHint = &status, &reason, code, hint
	if code != "" {
		f.FixLine, f.FixEndLine = 42, 44
	}
	return f
}

// What each status adds to the comment, between the proof and the mute line.
func TestCommentFix(t *testing.T) {
	const code = "\n\n```\n" + sampleCode + "\n```\n\n"
	const noteDE, noteEN = "Vorschlag eines Modells, nicht getestet: vor dem Übernehmen prüfen.\n\n",
		"Proposed by a model, not tested: review before you apply it.\n\n"
	base := sampleFinding()
	oneLine := withFix(base, store.FixProposed, "", sampleCode, "")
	oneLine.FixEndLine = oneLine.FixLine
	secret := withFix(base, store.FixProposed, "", sampleCode, "Hint")
	secret.Category = "hardcoded_secret"
	for name, tc := range map[string]struct {
		f      store.Finding
		de, en string
	}{
		"never asked": {base, "", ""},
		"proposed": {withFix(base, store.FixProposed, "", sampleCode, "Bind it."),
			"Vorgeschlagene Änderung, ersetzt Zeilen 42–44 im Commit 0123456789:" + code + "Bind it.\n\n" + noteDE,
			"Suggested change, replaces lines 42–44 at commit 0123456789:" + code + "Bind it.\n\n" + noteEN},
		"proposed, one line, no hint": {oneLine,
			"Vorgeschlagene Änderung, ersetzt Zeile 42 im Commit 0123456789:" + code + noteDE,
			"Suggested change, replaces line 42 at commit 0123456789:" + code + noteEN},
		"hint only": {withFix(base, store.FixHintOnly, "no_replacement", "", "Check the role in both places."),
			"Hinweis zur Behebung: Check the role in both places.\n\n" + noteDE,
			"How to fix: Check the role in both places.\n\n" + noteEN},
		"hint only without one": {withFix(base, store.FixHintOnly, "too_long", "", " \u202e"), "", ""},
		"none":                  {withFix(base, store.FixNone, "empty", "", ""), "", ""},
		"failed":                {withFix(base, store.FixFailed, "timed_out", "", ""), "", ""},
		"skipped":               {withFix(base, store.FixSkipped, store.FixReasonLimit, "", ""), "", ""},
		"hardcoded secret": {secret,
			"Dieses Credential gilt als kompromittiert: rotieren, dann aus dem Code und der Git-History entfernen.\n\n",
			"Treat this credential as compromised: rotate it, then remove it from the code and the git history.\n\n"},
	} {
		t.Run(name, func(t *testing.T) {
			for lang, want := range map[config.Lang]string{config.DE: tc.de, config.EN: tc.en} {
				today := strings.Replace(renderComment(lang, base, "u", commit, true), "`injection`", "`"+tc.f.Category+"`", 1)
				at := strings.LastIndex(strings.TrimSuffix(today, "\n"), "\n") + 1
				if got := renderComment(lang, tc.f, "u", commit, true); got != today[:at]+want+today[at:] {
					t.Errorf("%s: comment =\n%s\nwant this before its last line:\n%s", lang, got, want)
				}
				// Without the fix only the secret's sentence stays.
				if name != "hardcoded secret" {
					want = ""
				}
				if got := renderComment(lang, tc.f, "u", commit, false); got != today[:at]+want+today[at:] {
					t.Errorf("%s: comment without the fix =\n%s", lang, got)
				}
			}
		})
	}
}

// A replacement cannot close its fence or become an applicable suggestion,
// and a hint is as inert as the finding's other prose.
func TestCommentFixIsInert(t *testing.T) {
	hostile := "```suggestion\nx\n````\n@admin <b>\u202e"
	f := withFix(sampleFinding(), store.FixProposed, "", hostile, "# ask @admin, [see](https://evil.test) **now** <b>")
	got := renderComment(config.EN, f, "https://bb.test/link", commit, true)
	if want := ":\n\n`````\n```suggestion\nx\n````\n@admin <b>\n`````\n\n"; !strings.Contains(got, want) {
		t.Errorf("fence missing %q in:\n%s", want, got)
	}
	f = withFix(f, store.FixHintOnly, "", "", f.FixHint)
	for _, got := range []string{got, renderComment(config.EN, f, "https://bb.test/link", commit, true)} {
		if !strings.Contains(got, "\\# ask `@admin,` `[see](https://evil.test)` \\*\\*now\\*\\* \\<b\\>") {
			t.Errorf("hint not escaped in:\n%s", got)
		}
		if out := outsideCode(got); strings.Contains(out, "@") || strings.Contains(out, "evil") || strings.Contains(out, "suggestion") {
			t.Errorf("model text outside code in:\n%s", out)
		}
	}
}

func TestPRDescriptionGolden(t *testing.T) {
	marker := ".maloney/security-scan-2026-12-14-1.md"
	for _, lang := range []config.Lang{config.DE, config.EN} {
		got := prTitle(lang, "2026-12-14") + "\n\n" + prDescription(lang, prFacts{Critical: 3, Commit: commit,
			Marker: marker}) + "\n"
		golden(t, "pr_"+string(lang)+".golden", got)
	}
	one := prFacts{Critical: 1, Commit: commit, Marker: marker}
	if got := prDescription(config.EN, one); !strings.Contains(got, "1 critical finding in") {
		t.Errorf("singular: %s", got)
	}
	if got := prDescription(config.DE, one); !strings.Contains(got, "1 kritischen Befund ergeben") {
		t.Errorf("Singular: %s", got)
	}
}

// A scan cut at the chunk limit says so, with the files it reached, as its
// own paragraph after the intro; an uncut one says nothing of it.
func TestPRDescriptionCut(t *testing.T) {
	cut := prFacts{Critical: 2, Commit: commit, Marker: "m", Cut: true, FilesReached: 40, FilesTotal: 130}
	for lang, want := range map[config.Lang]string{
		config.EN: "\n\nThe scan covered only part of the repository: it reached the chunk limit after 40 of 130 files",
		config.DE: "\n\nDer Scan hat nur einen Teil des Repositorys abgedeckt: Er hat das Chunk-Limit nach 40 von 130 Dateien",
	} {
		got := prDescription(lang, cut)
		if !strings.Contains(got, want) {
			t.Errorf("%s: cut sentence missing:\n%s", lang, got)
		}
		whole := cut
		whole.Cut = false
		if got := prDescription(lang, whole); strings.Contains(got, "40") || strings.Contains(got, "Chunk") ||
			strings.Contains(got, "chunk") {
			t.Errorf("%s: uncut scan mentions the cut:\n%s", lang, got)
		}
	}
	end := store.EndChunkLimit
	s := &store.Scan{CommitID: commit, EndReason: &end, FilesScanned: 18, FilesSkipped: 2, FilesTotal: 110,
		FilesUnchanged: 20}
	if f := factsOf(s, 2, 2, "m"); f != cut {
		t.Errorf("factsOf cut scan = %+v, want %+v", f, cut)
	}
	s.EndReason = nil
	if f := factsOf(s, 2, 2, "m"); f.Cut {
		t.Errorf("factsOf scan without end reason = %+v, want not cut", f)
	}
}

// A PR that cannot take every finding under the comment cap says how many
// it holds of how many, and that the rest follows, as its own paragraph
// after the intro and before the cut one; an uncapped PR says nothing of it.
func TestPRDescriptionCapped(t *testing.T) {
	s := &store.Scan{CommitID: commit}
	capped := factsOf(s, 25, 10, "m")
	if capped.Left != 15 || capped.Critical != 25 {
		t.Fatalf("factsOf capped = %+v", capped)
	}
	for lang, want := range map[config.Lang]string{
		config.EN: "(scanned commit `0123456789`). Each finding is a comment on this pull request.\n\n" +
			"This pull request holds 10 of these 25 findings. The rest follows in a further pull request " +
			"once this one is merged or declined; when the repository changed in the meantime, it is scanned " +
			"again instead.\n\nThe scan covered only part",
		config.DE: "(gescannter Commit `0123456789`). Jeder Befund ist ein Kommentar in diesem Pull Request.\n\n" +
			"Dieser Pull Request enthält 10 dieser 25 Befunde. Der Rest folgt in einem weiteren Pull Request, " +
			"sobald dieser gemergt oder abgelehnt ist; hat sich das Repository inzwischen geändert, wird es " +
			"stattdessen neu gescannt.\n\nDer Scan hat nur einen Teil",
	} {
		both := capped
		both.Cut, both.FilesReached, both.FilesTotal = true, 4, 9
		if got := prDescription(lang, both); !strings.Contains(got, want) {
			t.Errorf("%s: capped paragraph missing or misplaced:\n%s", lang, got)
		}
		if got := prDescription(lang, factsOf(s, 25, 25, "m")); strings.Contains(got, "further pull request") ||
			strings.Contains(got, "weiteren Pull Request") {
			t.Errorf("%s: uncapped PR mentions a further one:\n%s", lang, got)
		}
	}
}

func TestNoSharpS(t *testing.T) {
	f := sampleFinding()
	f.HasSecret = true
	secret := f
	secret.Category = "hardcoded_secret"
	all := renderComment(config.DE, withFix(f, store.FixProposed, "", "x()", "y"), "u", commit, true) +
		renderComment(config.DE, withFix(f, store.FixHintOnly, "", "", "y"), "u", commit, true) +
		renderComment(config.DE, secret, "u", commit, true) +
		prDescription(config.DE, prFacts{Critical: 2, Left: 1, Commit: commit, Marker: "m", Cut: true, FilesTotal: 3}) +
		prTitle(config.DE, "d") + string(markerContent(config.DE, "d"))
	if strings.ContainsRune(all, 'ß') {
		t.Errorf("German text holds a sharp s:\n%s", all)
	}
}

// Model text that tries to leave its place: a mention, links, an image, raw
// HTML, block structure at line start, a fence in the evidence.
func TestHostileTextIsInert(t *testing.T) {
	f := sampleFinding()
	f.Headline = "Fix now @admin\n# pwned [click](https://evil.test/a) ![x](http://evil.test/i.png)"
	f.Explanation = strings.Join([]string{
		"# Heading", "> quote", "- item", "+ item", "1. item", "2) item", "---", "===", "```", "~~~",
		"    indented code", "<script>alert(1)</script> &amp; <img src=x>",
		"cc @root and @\"Jane Doe\", see www.evil.test or mailto:x@evil.test",
		"[ref]: https://evil.test", "| a | b |", "**bold** _em_ ~~strike~~ `code`",
		"\u202Eevil\u202C",
	}, "\n")
	f.Attack = "<a href=\"https://evil.test\">here</a>"
	f.Evidence = []string{"x := \"```\"", "````", "@admin [x](https://evil.test)"}
	f.Proof = nil
	got := renderComment(config.EN, f, "https://bb.test/link", commit, true)
	golden(t, "comment_hostile.golden", got)

	// Outside code, every '@' and URL sits in a code span, and the only link
	// is ours.
	prose := strings.Replace(outsideCode(got), "(<https://bb.test/link>)", "(OURS)", 1)
	for _, bad := range []string{"@", "://", "www.", "\u202E"} {
		if strings.Contains(prose, bad) {
			t.Errorf("%q outside code in:\n%s", bad, prose)
		}
	}
	// Raw HTML: every '<' escaped.
	if strings.Contains(strings.ReplaceAll(prose, `\<`, ""), "<") {
		t.Errorf("unescaped '<' outside code in:\n%s", prose)
	}
	if n := strings.Count(prose, "]("); n != 1 {
		t.Errorf("%d link targets outside code, want only ours:\n%s", n, prose)
	}
	for _, line := range strings.Split(prose, "\n") {
		for _, start := range []string{"#", ">", "- ", "+ ", "1. ", "2) ", "---", "===", "~~~", "    ", "["} {
			if strings.HasPrefix(line, start) {
				t.Errorf("line %q starts a block (%q)", line, start)
			}
		}
	}
	// The evidence fence is longer than the four-backtick line inside it.
	if !strings.Contains(got, "\n`````\n") {
		t.Errorf("evidence fence not longer than its content:\n%s", got)
	}
}

// outsideCode is s with fenced blocks and code spans removed.
func outsideCode(s string) string {
	var out []string
	fence := ""
	for _, line := range strings.Split(s, "\n") {
		if fence != "" {
			if line == fence {
				fence = ""
			}
			continue
		}
		if strings.HasPrefix(line, "```") && strings.Trim(line, "`") == "" {
			fence = line
			continue
		}
		out = append(out, stripSpans(line))
	}
	return strings.Join(out, "\n")
}

// stripSpans drops code spans from a line: a run of n backticks up to the
// next run of exactly n, as CommonMark pairs them. An escaped backtick is
// literal text.
func stripSpans(line string) string {
	var b strings.Builder
	for i := 0; i < len(line); {
		if line[i] == '\\' && i+1 < len(line) {
			b.WriteString(line[i : i+2])
			i += 2
			continue
		}
		if line[i] != '`' {
			b.WriteByte(line[i])
			i++
			continue
		}
		n := 0
		for i+n < len(line) && line[i+n] == '`' {
			n++
		}
		end := closingRun(line, i+n, n)
		if end < 0 {
			b.WriteString(line[i : i+n])
			i += n
			continue
		}
		i = end + n
	}
	return b.String()
}

func closingRun(line string, from, n int) int {
	for j := from; j < len(line); {
		if line[j] != '`' {
			j++
			continue
		}
		m := 0
		for j+m < len(line) && line[j+m] == '`' {
			m++
		}
		if m == n {
			return j
		}
		j += m
	}
	return -1
}

func TestSecretMasked(t *testing.T) {
	f := sampleFinding()
	f.Category = "hardcoded_secret"
	f.HasSecret = true
	f.Evidence = []string{`    db.password = "Zx9!kQ2#pLm7"`, `-----BEGIN RSA PRIVATE KEY-----`, `AKIAABCDEFGHIJKLMNOP`} // ship:allow-secret: fake key shape
	f.Proof = []string{`String token = "Zx9!kQ2#pLm7";`}
	got := renderComment(config.DE, f, "u", commit, true)
	for _, secret := range []string{"Zx9!kQ2#pLm7", "BEGIN RSA", "AKIA"} {
		if strings.Contains(got, secret) {
			t.Errorf("secret %q in comment:\n%s", secret, got)
		}
	}
	for _, kept := range []string{"    db.password = ****", "String token = ****", "\n****\n", "sind maskiert."} {
		if !strings.Contains(got, kept) {
			t.Errorf("missing %q in:\n%s", kept, got)
		}
	}

	// A proof line the scan's shapes call a secret is masked even when the
	// evidence carries none: validation never looks at proof.
	f = sampleFinding()
	f.Proof = []string{`key := "ghp_abcdefghijklmnopqrstuvwxyz0123"`}
	got = renderComment(config.EN, f, "u", commit, true)
	if strings.Contains(got, "ghp_") || !strings.Contains(got, "key := ****") {
		t.Errorf("proof secret not masked:\n%s", got)
	}

	// The key on one line, its literal on the next.
	f.Proof = []string{"static final String DB_PASSWORD =", `    "hunter2pass";`}
	got = renderComment(config.EN, f, "u", commit, true)
	if strings.Contains(got, "hunter2pass") {
		t.Errorf("proof secret over two lines not masked:\n%s", got)
	}
}

func TestQuotedLines(t *testing.T) {
	for _, tc := range []struct {
		name      string
		lines     []string
		hasSecret bool
		want      []string
		masked    bool
	}{
		{"nothing", nil, true, nil, false},
		{"plain, blank and control characters out", []string{"a\x07 := b()", " \u202e ", "\tc()\r"}, false, []string{"a := b()", "\tc()"}, false},
		{"flagged", []string{"a := b()", "c()"}, true, []string{"a := ****", "****"}, true},
		// Shown without the invisible character, it would be the secret.
		{"split by a dropped character", []string{"AKIAABCD\u200eEFGHIJKLMNOP"}, false, []string{"****"}, true}, // ship:allow-secret: fake key shape
	} {
		if got, masked := QuotedLines(tc.lines, tc.hasSecret); !slices.Equal(got, tc.want) || masked != tc.masked {
			t.Errorf("%s: %q, %v; want %q, %v", tc.name, got, masked, tc.want, tc.masked)
		}
	}
}

func TestMaskLine(t *testing.T) {
	cases := map[string]string{
		`  apiKey: "x"`:            `  apiKey: ****`,
		`password=hunter2`:         `password= ****`,
		`AKIAABCDEFGHIJKLMNOP`:     `****`, // ship:allow-secret: fake key shape
		`=leading`:                 `****`,
		`String token = "abc";`:    `String token = ****`,
		`final String pw := "abc"`: `final String pw := ****`,
		`creds = {"u": "a"}`:       `creds = ****`,
		// A literal before the separator: nothing is kept.
		`login("admin", "hunter2", timeout=5)`:     `****`,
		`if (pw.equals("hunter2")) { ok = true; }`: `****`,
		`"sk-abcdefghijklmnopqrstuv": 1`:           `****`, // ship:allow-secret: fake key shape
	}
	for in, want := range cases {
		if got := maskLine(in); got != want {
			t.Errorf("maskLine(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMuteReply(t *testing.T) {
	yes := []string{"false positive", "False Positive", "  false positive.  ", "FALSE POSITIVE.\n",
		"Fehlalarm", "fehlalarm.", "\tFEHLALARM "}
	no := []string{"", "false", "false  positive", "false positive!", "false positive..", "is this a false positive?",
		"**false positive**", "`false positive`", "Fehlalarm, sorry", "false-positive", "kein Fehlalarm",
		"Fehlalarm:", "false positive: \n", "Fehlalarm:\u202e", ":", ": reason", "not a false positive: see line 3",
		"Is it a false positive: yes or no?", "Frage: Fehlalarm", "Fehlalarm? Grund: Proxy",
		// An accepted risk needs its reason, and only the risk can be accepted.
		"Risiko akzeptiert", "risk accepted.", "Risiko akzeptiert:", "risk accepted: \n", "Risiko akzeptiert:\u202e",
		"Akzeptiert: fixen wir morgen", "accepted: we fix it tomorrow", "Risiko nicht akzeptiert: zu hoch",
		"Is the risk accepted: yes or no?", "risk accepted: .", "Risiko akzeptiert: <Begründung>", "risk accepted: <reason>"}
	for _, s := range yes {
		if kind, reason, ok := MuteReply(s); !ok || kind != store.MuteFalsePositive || reason != "" {
			t.Errorf("MuteReply(%q) = %q, %q, %v; want a false positive without a reason", s, kind, reason, ok)
		}
	}
	for _, s := range no {
		if kind, reason, ok := MuteReply(s); ok || kind != "" || reason != "" {
			t.Errorf("MuteReply(%q) = %q, %q, %v; want no mute", s, kind, reason, ok)
		}
	}
	for s, want := range map[string]string{
		"Risiko akzeptiert: kurze URL":                    "kurze URL",
		" RISK ACCEPTED:the URL must stay short. ":        "the URL must stay short.",
		"risk accepted: " + strings.Repeat("ü", 501):      strings.Repeat("ü", 500),
		"risiko akzeptiert:\r\nerste Zeile\r\nz\u202ewei": "erste Zeile\nzwei",
	} {
		if kind, reason, ok := MuteReply(s); !ok || kind != store.MuteAcceptedRisk || reason != want {
			t.Errorf("MuteReply(%q) = %q, %q, %v; want an accepted risk, %q", s, kind, reason, ok, want)
		}
	}
	for s, want := range map[string]string{
		"Fehlalarm: der Proxy prüft die Rolle":     "der Proxy prüft die Rolle",
		" FALSE POSITIVE:public on purpose. ":      "public on purpose.",
		"false positive: see: https://wiki/x":      "see: https://wiki/x",
		"Fehlalarm:\r\nerste Zeile\r\nzweite":      "erste Zeile\nzweite",
		"Fehlalarm: a\x00b\u202ec\u2066d":          "abcd",
		"Fehlalarm: " + strings.Repeat("ü", 501):   strings.Repeat("ü", 500),
		"Fehlalarm: " + strings.Repeat("a b", 200): strings.TrimSpace(strings.Repeat("a b", 200)[:500]),
	} {
		if kind, reason, ok := MuteReply(s); !ok || kind != store.MuteFalsePositive || reason != want {
			t.Errorf("MuteReply(%q) = %q, %q, %v; want %q", s, kind, reason, ok, want)
		}
	}
	if MutePhrase(config.DE) != MutePhraseDE || MutePhrase(config.EN) != MutePhraseEN || MutePhrase("") != MutePhraseDE {
		t.Error("MutePhrase by language")
	}
	if AcceptPhrase(config.DE) != AcceptPhraseDE || AcceptPhrase(config.EN) != AcceptPhraseEN || AcceptPhrase("") != AcceptPhraseDE {
		t.Error("AcceptPhrase by language")
	}
}

// Comment and description name both replies as MuteReply reads them.
func TestTextsNameBothReplies(t *testing.T) {
	for lang, want := range map[config.Lang][]string{
		config.DE: {"`Fehlalarm`", "`Risiko akzeptiert: <Begründung>`", "Pflicht"},
		config.EN: {"`false positive`", "`risk accepted: <reason>`", "required"},
	} {
		for name, text := range map[string]string{
			"comment":     renderComment(lang, store.Finding{Headline: "h", File: "f.go", Line: 1, EndLine: 1}, "https://x", "abc", false),
			"description": prDescription(lang, prFacts{Critical: 1, Commit: "abc", Marker: "marker.md"}),
		} {
			for _, w := range want {
				if !strings.Contains(text, w) {
					t.Errorf("%s %s lacks %q:\n%s", lang, name, w, text)
				}
			}
			if strings.Contains(text, "%!") {
				t.Errorf("%s %s is misformatted:\n%s", lang, name, text)
			}
		}
	}
}
