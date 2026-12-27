package scan

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/chunk"
)

// The finding's evidence quotes this line of app.go (line 5).
const sqlLine = "db.Exec(\"SELECT * FROM t WHERE x = '\" + q + \"'\")"

func scanFiles() []chunk.File {
	return []chunk.File{
		{Path: "app.go", Content: "package app\n" + // 1
			"\n" + // 2
			"func h(w http.ResponseWriter, r *http.Request) {\n" + // 3
			"\tq := r.URL.Query().Get(\"q\")\n" + // 4
			"\t" + sqlLine + "\n" + // 5
			"}\n" + // 6
			"\n" + // 7
			"}\n"}, // 8
		{Path: "cfg/db.yaml", Content: "db:\n  password: hunter2hunter2\n", StartLine: 10},
	}
}

// scanIdx shows app.go lines 1-8 and, as a window, cfg/db.yaml lines 10-11.
func scanIdx() Index { return IndexFiles(scanFiles()) }

func injection(line int, evidence ...string) Finding {
	return Finding{File: "app.go", Line: line, EndLine: line, Category: "injection",
		Headline: "SQL built from the query string", Explanation: "`q` is concatenated", Attack: "GET /?q=' OR 1=1 --",
		Evidence: evidence}
}

func TestIndexFiles(t *testing.T) {
	idx := IndexFiles([]chunk.File{
		{Path: "a.go", Content: "one\r\ntwo\n"},
		{Path: "a.go", Content: "ninety\nninety-one", StartLine: 90},
	})
	fa := idx["a.go"]
	if len(idx) != 1 || len(fa.Shown) != 4 || fa.Shown[1] != hashLine("one") || fa.Shown[91] != hashLine("  ninety-one ") {
		t.Errorf("index = %+v", idx)
	}
	if lastShown(fa) != 91 || lastShown(FileIndex{}) != 0 {
		t.Error("lastShown")
	}
}

func TestValidateScanFindingsDrops(t *testing.T) {
	secret := injection(5, sqlLine)
	secret.Explanation = "uses token=ghp_abcdefghijklmnopqrstuvwxyz0123"
	category := injection(5, sqlLine)
	category.Category = "denial_of_service"
	unknown := injection(5, sqlLine)
	unknown.File = "other.go"

	cases := map[string]struct {
		f    Finding
		want string
	}{
		"unknown file":       {unknown, DropUnknownFile},
		"unknown category":   {category, DropUnknownCategory},
		"secret in text":     {secret, DropSecretInText},
		"no evidence":        {injection(5, " ", ""), DropNoEvidence},
		"only notes":         {injection(5, "// the bug is here", "..."), DropNoEvidence},
		"evidence not found": {injection(5, sqlLine, "os.Exit(1)"), DropEvidenceNotFound},
		// Forgiving more than five lines or two lines in one entry excuses
		// none of them.
		"one invented of six":        {injection(5, sqlLine, "}", "package app", "}", "}", "os.Exit(1)"), DropEvidenceNotFound},
		"invented line in one entry": {injection(5, sqlLine+"\nos.Exit(1)"), DropEvidenceNotFound},
		// A bare diff marker or gutter quotes no code, though stripped it
		// would hash like the blank lines 2 and 7.
		"only a minus":  {injection(5, "-"), DropNoEvidence},
		"only a plus":   {injection(5, "+ "), DropNoEvidence},
		"only a gutter": {injection(5, "    2  "), DropNoEvidence},
		// The quote is real but in another file: the scan has no
		// cross-file evidence.
		"evidence in another file": {injection(5, "password: hunter2hunter2"), DropEvidenceNotFound},
		// "}" is on lines 6 and 8, neither near line 1: nowhere to move.
		"anchor mismatch": {injection(1, "}"), DropAnchorMismatch},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			v := ValidateScanFindings([]Finding{c.f}, scanIdx())
			if len(v.Kept) != 0 || len(v.Dropped) != 1 || v.Dropped[0].Reason != c.want {
				t.Fatalf("got %+v, want dropped for %s", v, c.want)
			}
			if v.Dropped[0].Finding.File != c.f.File {
				t.Error("a drop carries the finding as sent")
			}
		})
	}
}

func TestValidateScanFindingsKeeps(t *testing.T) {
	t.Run("on its line, path prefix resolved", func(t *testing.T) {
		f := injection(4, sqlLine)
		f.File = "b/app.go"
		v := ValidateScanFindings([]Finding{f}, scanIdx())
		if len(v.Kept) != 1 || v.Kept[0].File != "app.go" || v.Kept[0].Line != 4 {
			t.Fatalf("got %+v", v)
		}
	})

	t.Run("re-anchored with its span", func(t *testing.T) {
		f := injection(40, sqlLine)
		f.EndLine = 41
		v := ValidateScanFindings([]Finding{f}, scanIdx())
		if len(v.Kept) != 1 || v.Kept[0].Line != 5 || v.Kept[0].EndLine != 6 {
			t.Fatalf("got %+v", v)
		}
	})

	t.Run("near but off the file moves to the evidence", func(t *testing.T) {
		f := injection(13, "password: hunter2hunter2")
		f.File, f.Category = "cfg/db.yaml", CategoryHardcodedSecret
		f.Headline, f.Explanation, f.Attack = "Database password checked in", "`db.password` in cfg/db.yaml line 11", "read the repo"
		v := ValidateScanFindings([]Finding{f}, scanIdx())
		if len(v.Kept) != 1 || v.Kept[0].Line != 11 || v.Kept[0].EndLine != 11 {
			t.Fatalf("got %+v", v)
		}
	})

	// A gutter copied from the prompt still matches, and the kept evidence
	// is the line as matched.
	t.Run("pasted gutter", func(t *testing.T) {
		v := ValidateScanFindings([]Finding{injection(5, "    5  \t"+sqlLine, "...")}, scanIdx())
		if len(v.Kept) != 1 {
			t.Fatalf("got %+v", v)
		}
		if got := v.Kept[0].Evidence; len(got) != 1 || strings.TrimSpace(got[0]) != sqlLine {
			t.Errorf("evidence = %q, want the matched line alone", got)
		}
	})

	// A bare marker beside a real line is left out like a note: the finding
	// stands on the real line alone.
	t.Run("real line and a bare marker", func(t *testing.T) {
		v := ValidateScanFindings([]Finding{injection(5, sqlLine, "-", "    7  ")}, scanIdx())
		if len(v.Kept) != 1 {
			t.Fatalf("got %+v", v)
		}
		k := v.Kept[0]
		if len(k.Evidence) != 1 || strings.TrimSpace(k.Evidence[0]) != sqlLine {
			t.Errorf("evidence = %q, want the real line alone", k.Evidence)
		}
		if got, want := EvidenceHashes(k), EvidenceHashes(injection(5, sqlLine)); len(got) == 0 || !slices.Equal(got, want) {
			t.Errorf("EvidenceHashes = %v, want %v", got, want)
		}
	})

	t.Run("two lines in one entry", func(t *testing.T) {
		v := ValidateScanFindings([]Finding{injection(5, sqlLine+"\n\n}")}, scanIdx())
		if len(v.Kept) != 1 || !slices.Equal(v.Kept[0].Evidence, []string{sqlLine, "}"}) {
			t.Fatalf("got %+v", v)
		}
	})

	t.Run("escaped indentation", func(t *testing.T) {
		v := ValidateScanFindings([]Finding{injection(5, `\t`+sqlLine)}, scanIdx())
		if len(v.Kept) != 1 || !slices.Equal(v.Kept[0].Evidence, []string{sqlLine}) {
			t.Fatalf("got %+v", v)
		}
	})

	// The whole struct quoted, the flaw in its last fields: those stay.
	t.Run("over five lines keeps the nearest", func(t *testing.T) {
		fields := []string{"type User struct {", "ID int64", "Name string", "Email string", "Phone string", "Hash string", "IBAN string"}
		idx := IndexFiles([]chunk.File{{Path: "app.go", Content: strings.Join(fields, "\n")}})
		v := ValidateScanFindings([]Finding{injection(6, fields...)}, idx)
		if len(v.Kept) != 1 || v.Kept[0].Line != 6 || !slices.Equal(v.Kept[0].Evidence, fields[2:]) {
			t.Fatalf("got %+v", v)
		}
	})

	t.Run("end past the file is clamped to its last shown line", func(t *testing.T) {
		f := injection(5, sqlLine)
		f.EndLine = 999_999
		v := ValidateScanFindings([]Finding{f}, scanIdx())
		if len(v.Kept) != 1 || v.Kept[0].Line != 5 || v.Kept[0].EndLine != 8 {
			t.Fatalf("got %+v", v)
		}
	})

	t.Run("span capped", func(t *testing.T) {
		var b strings.Builder
		for i := 1; i <= 1000; i++ {
			fmt.Fprintf(&b, "line %d\n", i)
		}
		idx := IndexFiles([]chunk.File{{Path: "big.go", Content: b.String(), StartLine: 1}})
		f := Finding{File: "big.go", Line: 10, EndLine: 900, Category: "injection",
			Headline: "h", Explanation: "e", Attack: "a", Evidence: []string{"line 10"}}
		v := ValidateScanFindings([]Finding{f}, idx)
		if len(v.Kept) != 1 || v.Kept[0].Line != 10 || v.Kept[0].EndLine != 10+MaxSpan {
			t.Fatalf("got %+v", v)
		}
	})

	t.Run("end before line is one line", func(t *testing.T) {
		f := injection(5, sqlLine)
		f.EndLine = 2
		v := ValidateScanFindings([]Finding{f}, scanIdx())
		if len(v.Kept) != 1 || v.Kept[0].EndLine != 5 {
			t.Fatalf("got %+v", v)
		}
	})

	// Within the slack of its evidence on a shown line: the model's line
	// stands, a block's opening line as honest as the one that breaks.
	t.Run("near its evidence, its own line", func(t *testing.T) {
		f := injection(7, sqlLine)
		v := ValidateScanFindings([]Finding{f}, scanIdx())
		if len(v.Kept) != 1 || v.Kept[0].Line != 7 {
			t.Fatalf("got %+v", v)
		}
	})
}

// The forgiving forms: a comment marker lost, a diff marker added, a line
// wrapped as a string literal; a note and an elision left out.
func TestMatcherForms(t *testing.T) {
	idx := IndexFiles([]chunk.File{{Path: "a.go", Content: "// Deliver sends the mail.\n" + // 1
		"func Deliver() {\n" + // 2
		"\texec(cmd)\n" + // 3
		"}\n" + // 4
		"x := \"retry\"\n"}}) // 5
	fa := idx["a.go"]
	for quote, want := range map[string]bool{
		"Deliver sends the mail.":       true,
		`"// Deliver sends the mail."`:  true,
		`"\texec(cmd)"`:                 true,
		"+\texec(cmd)":                  true,
		"    3  \texec(cmd)":            true,
		`\texec(cmd)`:                   true,
		`\t\texec(cmd)`:                 true,
		`exec(\tcmd)`:                   false, // only an indentation is unescaped
		`x := "retry"`:                  true,
		`"retry"`:                       false, // no marker put back on an unwrapped literal
		"exec(other)":                   false,
		`"not \"valid json\" or go \q"`: false,
		`""`:                            false,
	} {
		if _, _, found := matchEvidence(quote, fa); found != want {
			t.Errorf("%q: found %v, want %v", quote, found, want)
		}
	}
	for quote, want := range map[string]bool{
		"// the bug is here": true, "#": true, "…": true, "/* note */": true, `"// a note"`: true,
		"/* nolint */ err = nil": false, "#include <x>": false, "...rest": false, "*p = 1": false,
	} {
		if isAnnotation(quote) != want {
			t.Errorf("isAnnotation(%q) = %v, want %v", quote, !want, want)
		}
	}
	q := quotedLines([]string{"", "\texec(cmd)", "// close is missing here", "nowhere()"}, fa)
	if len(q) != 2 || !q[0].found || q[1].found || q[1].text != "nowhere()" {
		t.Errorf("quoted = %+v", q)
	}
	// Blank once stripped: no match, though the file has blank lines.
	blanks := scanIdx()["app.go"]
	for _, quote := range []string{"-", "+", " + ", "    2  ", "   7 +", `"-"`, `\t`} {
		if _, _, found := matchEvidence(quote, blanks); found {
			t.Errorf("%q matched a blank line", quote)
		}
	}
	if _, _, found := matchEvidence("}", blanks); !found {
		t.Error("a real line no longer matches")
	}
	if s, ok := unwrapQuoted(`"bad \q escape"`); !ok || s != `bad \q escape` {
		t.Errorf("unwrap = %q, %v", s, ok)
	}
}

func TestShownPath(t *testing.T) {
	idx := Index{"a/real.go": {}, "x.go": {}}
	for in, want := range map[string]string{"a/real.go": "a/real.go", "b/x.go": "x.go", "a/x.go": "x.go", "c/x.go": "c/x.go", "b/none.go": "b/none.go"} {
		if got := shownPath(in, idx); got != want {
			t.Errorf("shownPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFingerprint(t *testing.T) {
	base := injection(5, "q := r.URL.Query().Get(\"q\")", "db.Exec(x)")
	fp := Fingerprint("PROJ", "repo", base)
	if len(fp) != 64 {
		t.Fatalf("fingerprint %q is no hex sha256", fp)
	}

	same := base
	same.Line, same.EndLine = 50, 52
	same.Evidence = []string{"  db.Exec(x)", "q := r.URL.Query().Get(\"q\")", "db.Exec(x)", ""}
	if Fingerprint("PROJ", "repo", same) != fp {
		t.Error("a line shift, evidence order, whitespace or a duplicate changed the fingerprint")
	}

	other := func(mut func(*Finding)) Finding {
		f := base
		f.Evidence = append([]string(nil), base.Evidence...)
		mut(&f)
		return f
	}
	for name, got := range map[string]string{
		"file":     Fingerprint("PROJ", "repo", other(func(f *Finding) { f.File = "b.go" })),
		"category": Fingerprint("PROJ", "repo", other(func(f *Finding) { f.Category = "xss" })),
		"evidence": Fingerprint("PROJ", "repo", other(func(f *Finding) { f.Evidence[1] = "db.Query(x)" })),
		"repo":     Fingerprint("PROJ", "repo2", base),
		"project":  Fingerprint("OTHER", "repo", base),
		// The separator keeps the fields apart.
		"split": Fingerprint("PRO", "Jrepo", base),
	} {
		if got == fp {
			t.Errorf("a different %s gave the same fingerprint", name)
		}
	}
}

// Validation sets the evidence to the matched lines, so a pasted gutter
// does not change the fingerprint.
func TestFingerprintAfterValidation(t *testing.T) {
	a := ValidateScanFindings([]Finding{injection(5, sqlLine)}, scanIdx()).Kept
	b := ValidateScanFindings([]Finding{injection(5, "    5  "+sqlLine)}, scanIdx()).Kept
	if len(a) != 1 || len(b) != 1 || Fingerprint("P", "r", a[0]) != Fingerprint("P", "r", b[0]) {
		t.Errorf("fingerprints differ: %+v vs %+v", a, b)
	}
}

func TestHasSecret(t *testing.T) {
	if HasSecret(injection(5, "db.Exec(x)")) {
		t.Error("plain code is no secret")
	}
	if !HasSecret(injection(5, `apiKey := "ghp_abcdefghijklmnopqrstuvwxyz0123"`)) {
		t.Error("a token in the evidence is")
	}
	f := injection(5, "db:")
	f.Category = CategoryHardcodedSecret
	if !HasSecret(f) {
		t.Error("the hardcoded_secret category always is")
	}
}

func TestSecretLike(t *testing.T) {
	for s, want := range map[string]bool{
		`password = "admin123"`:                 true,
		"db.password=admin123":                  true,
		"token: ${TOKEN}":                       false,
		"AKIAEXAMPLEEXAMPLEXXX":                 true,  // fake: one character too long for the gate's own scan
		"aB3dE5gH7jK9mN1pQ3sT5vW7":              true,  // shifts class at almost every character
		"new ByteArrayInputStream(raw)":         false, // short words shift as often as a key
		"Base64InputStreamReader":               false,
		"ByteArrayInputStream7aQ9zK2xW4":        true, // words do not excuse the rest of the run
		"handleConnectionRecoveryTimeout":       false,
		"base64.RawURLEncoding.EncodeToString":  false,
		"-----BEGIN RSA PRIVATE KEY-----":       true,
		"the request carries the session id":    false,
		"path/to/some/deeply/nested/directory/": false,
	} {
		if got := SecretLike(s); got != want {
			t.Errorf("SecretLike(%q) = %v, want %v", s, got, want)
		}
	}
	if AnySecretLike("a", "b") || !AnySecretLike("a", `secret: "s3"`) {
		t.Error("AnySecretLike")
	}
}
