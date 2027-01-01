package scan

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/files"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/prompts"
)

func TestValidateFix(t *testing.T) {
	shown := map[int]string{1: "def f(q):", 2: "    run(q)", 3: "", 4: "    return 1"}
	for n := 10; n < 50; n++ {
		shown[n] = fmt.Sprintf("line %d", n)
	}
	const hint = "Bind q as a parameter."
	key := "AKIA" + "ABCDEFGHIJKLMNOP"
	long := func(n int) string { return strings.TrimSuffix(strings.Repeat("x\n", n), "\n") }
	hintOnly := func(reason string) Fix { return Fix{Status: FixHintOnly, Reason: reason, Hint: hint} }
	for name, c := range map[string]struct {
		line, end         int
		replacement, hint string
		want              Fix
	}{
		"proposed":        {2, 2, "    run(quote(q))", hint, Fix{Status: FixProposed, Line: 2, EndLine: 2, Replacement: "    run(quote(q))", Hint: hint}},
		"no hint":         {2, 2, "    ok()", "", Fix{Status: FixProposed, Line: 2, EndLine: 2, Replacement: "    ok()"}},
		"newlines":        {2, 2, "\r\n\n    a()\r\n    b()\r\n", hint, Fix{Status: FixProposed, Line: 2, EndLine: 2, Replacement: "    a()\n    b()", Hint: hint}},
		"hint one line":   {2, 2, "    ok()", " Bind q\n\tas a\u202e parameter. ", Fix{Status: FixProposed, Line: 2, EndLine: 2, Replacement: "    ok()", Hint: hint}},
		"hint only":       {0, 0, "", hint, hintOnly(FixNoReplacement)},
		"newline only":    {0, 0, "\n", hint, hintOnly(FixNoReplacement)},
		"nothing":         {0, 0, "", " \n", Fix{Status: FixNone}},
		"secret in hint":  {2, 2, "    ok()", "Replace " + key + " by a setting.", Fix{Status: FixNone, Reason: FixSecretInText}},
		"secret past cut": {2, 2, "    ok()", strings.Repeat("a ", MaxFixHint/2-3) + key, Fix{Status: FixNone, Reason: FixSecretInText}},
		"empty":           {2, 2, "", hint, hintOnly(FixEmpty)},
		"blank":           {2, 2, " \n\t", hint, hintOnly(FixEmpty)},
		"no range":        {0, 0, "    ok()", hint, hintOnly(FixRangeInvalid)},
		"end before line": {4, 2, "    ok()", hint, hintOnly(FixRangeInvalid)},
		"not shown":       {4, 5, "    ok()", hint, hintOnly(FixRangeInvalid)},
		"refused no hint": {4, 5, "    ok()", "", Fix{Status: FixNone, Reason: FixRangeInvalid}},
		"30 lines":        {10, 39, "ok()", hint, Fix{Status: FixProposed, Line: 10, EndLine: 39, Replacement: "ok()", Hint: hint}},
		"31 lines":        {10, 40, "ok()", hint, hintOnly(FixRangeInvalid)},
		"60 new lines":    {2, 2, long(MaxFixLines), hint, Fix{Status: FixProposed, Line: 2, EndLine: 2, Replacement: long(MaxFixLines), Hint: hint}},
		"61 new lines":    {2, 2, long(MaxFixLines + 1), hint, hintOnly(FixTooLong)},
		"too many bytes":  {2, 2, strings.Repeat("x ", MaxFixBytes/2) + "x", hint, hintOnly(FixTooLong)},
		"secret":          {2, 2, "    ok()\n    password = \"hunter2pass\"", hint, hintOnly(FixSecretInText)},
		"secret over two": {2, 2, "    PASSWORD =\n      \"hunter2pass\"", hint, hintOnly(FixSecretInText)},
		"noop":            {1, 4, "def f(q):\n\n    run(q)\n    return 1\n", hint, hintOnly(FixNoop)},
		"re-indented":     {2, 2, "        run(q)", hint, Fix{Status: FixProposed, Line: 2, EndLine: 2, Replacement: "        run(q)", Hint: hint}},
	} {
		if got := ValidateFix(c.line, c.end, c.replacement, c.hint, "a.py", shown); got != c.want {
			t.Errorf("%s: got %+v, want %+v", name, got, c.want)
		}
	}
	got := ValidateFix(0, 0, "", strings.Repeat("ä ", MaxFixHint), "a.py", shown)
	if n := len([]rune(got.Hint)); got.Status != FixHintOnly || n == 0 || n > MaxFixHint {
		t.Errorf("long hint: %d runes, %+v", n, got)
	}
}

// Plain code is no secret, a literal is: what a patch may hold, by file.
func TestValidateFixSecrets(t *testing.T) {
	random := "q7Rz2" + "Lm9Xv4" + "Tb8Wc1Kd6Np3"
	for _, c := range []struct {
		file, before, replacement, after string
		secret                           bool
	}{
		{"A.java", "", "new ObjectInputStream(new ByteArrayInputStream(data))", "", false},
		{"a.py", "", "password = settings.DB_PASSWORD", "", false},
		{"a.ts", "", "password: req.body.password,", "", false},
		{"a.ts", "", "password: hash,", "", false},
		{"a.ts", "", "token: string,", "", false},
		{"a.py", "", `password = os.environ["DB_PASSWORD"]`, "", false},
		{"a.ts", "", `const secret = process.env.JWT_SECRET ?? "";`, "", false},
		{"a.py", "", `password = ""`, "", false},
		{"a.py", "", `password = "<password>"`, "", false},
		{"a.py", "", `password = "change-me"`, "", false},
		{"a.ts", "", "token: `${req.token}`,", "", false},
		{"a.py", "", `token = f"{scheme}{value}"`, "", false},
		{"a.ts", "", `token_type: "bearer",`, "", false},
		{"a.ts", "", `password: "Enter your password",`, "", false},
		{"A.java", "", `q = "SELECT 1 WHERE token = '" + token + "'";`, "", false},
		{"A.java", "", `q = "SELECT 1 WHERE token='"+token+"'";`, "", false},
		{"a.html", "", `<input type="password" name="current">`, "", false},
		{"A.java", "", `Class.forName("ByteArrayInputStreamFactoryImpl")`, "", false},
		{"A.java", "", "AES256GcmB64KeyV2Decoder9x(data)", "", false},
		{"a.py", "", `password = "hunter2pass"`, "", true},
		{"a.py", "", `password = 'hunter2pass'`, "", true},
		{"a.py", "", `password = """hunter2pass"""`, "", true},
		{"a.py", "", `password: str = "hunter2pass"`, "", true},
		{"a.go", "", `const password string = "hunter2pass"`, "", true},
		{"a.go", "", `password := "hunter2pass"`, "", true},
		{"a.go", "", "apiKey = `hunter2pass`", "", true},
		{"a.rb", "", `{ :password => "hunter2pass" }`, "", true},
		{"a.py", "", `cfg["token"] = b"hunter2pass"`, "", true},
		{"a.ts", "", "\"x-api-key\": \"hunter2pass\",", "", true},
		{"a.sql", "", "password: '${DB_PASSWORD:-hunter2pass}'", "", true},
		{"a.go", "", `sign("` + random + `", body)`, "", true},
		{"a.go", "", `sign("` + random, "", true},
		{"a.go", "", "AKIA" + "ABCDEFGHIJKLMNOP", "", true},
		// The neighbours: a key out there gives the literal away, a secret of
		// their own is not the patch's.
		{"A.java", "String dbPassword =", `    "hunter2pass" + req.getParameter("x");`, "", true},
		{"A.java", "String name =", `    "hunter2pass" + req.getParameter("x");`, "", false},
		{"a.py", "", `password = \`, `    "hunter2pass"`, false},
		{"a.py", "", `password =`, `    "hunter2pass"`, true},
		{"a.py", `password = "hunter2pass"`, "run(quote(q))", `token = "hunter2pass"`, false},
		// Unquoted, a value and an identifier look the same: the file decides.
		{"app.yaml", "", "password: hunter2pass", "", true},
		{"app.yaml", "password:", "  hunter2pass", "", true},
		{"conf/db.properties", "", "db.password=hunter2pass", "", true},
		{"Dockerfile.prod", "", "DB_PASSWORD=hunter2pass", "", true},
		{"app.yaml", "", "password: ${DB_PASSWORD}", "", false},
	} {
		shown := map[int]string{1: c.before, 2: "old", 3: c.after}
		got := ValidateFix(2, 2, c.replacement, "h", c.file, shown)
		if want := map[bool]string{true: FixSecretInText}[c.secret]; got.Reason != want || (got.Status == FixProposed) == c.secret {
			t.Errorf("%s: %q after %q: %+v, want secret %v", c.file, c.replacement, c.before, got, c.secret)
		}
	}
}

// Withheld is the fix of a hardcoded secret and of evidence that holds a secret
// by the rule for a replacement in that file, not by the one for masking.
func TestFixWithheld(t *testing.T) {
	for _, c := range []struct {
		file, category string
		evidence       []string
		want           bool
	}{
		{"A.java", "unsafe_deserialization", []string{"new ObjectInputStream(new ByteArrayInputStream(data))"}, false},
		{"a.ts", "injection", []string{"password: hash,"}, false},
		{"a.go", "injection", nil, false},
		{"a.go", CategoryHardcodedSecret, []string{"run(q)"}, true},
		{"A.java", "injection", []string{"run(q);", `String dbPassword = "hunter2pass";`}, true},
		{"A.java", "injection", []string{"String dbPassword =", `    "hunter2pass";`}, true},
		{"app.yaml", "unsafe_config", []string{"password: hunter2pass"}, true},
		{"app.yaml", "unsafe_config", []string{"password:", "  hunter2pass"}, true},
		{"app.yaml", "unsafe_config", []string{"password: ${DB_PASSWORD}"}, false},
	} {
		if got := FixWithheld(Finding{File: c.file, Category: c.category, Evidence: c.evidence}); got != c.want {
			t.Errorf("%s, %s, %q: %v, want %v", c.file, c.category, c.evidence, got, c.want)
		}
	}
}

// What the prompt put around the code, or a model likes to, is no code.
func TestValidateFixMalformed(t *testing.T) {
	shown := map[int]string{1: "a(", 2: "b", 3: "+c)"}
	for replacement, want := range map[string]string{
		"   42  run(q)":                    FixMalformed,
		"   42  run(q)\n\n   43\n   44  }": FixMalformed,
		"```python\nrun(q)\n```":           FixMalformed,
		"```\nrun(q)":                      FixMalformed,
		"run(q)\n~~~":                      FixMalformed,
		"-run(q)\n+run(quote(q))":          FixMalformed,
		"+    run(quote(q))":               FixMalformed,
		"   42  run(q)\nrun(q)":            "",
		"42":                               "",
		"    + \" WHERE id = ?\"":          "",
		"- a\n- b":                         "",
		"x = '```'":                        "",
	} {
		got := ValidateFix(1, 2, replacement, "h", "a.py", shown)
		if got.Reason != want || (got.Status == FixProposed) != (want == "") {
			t.Errorf("%q: %+v, want reason %q", replacement, got, want)
		}
	}
	// Code that starts so itself.
	if got := ValidateFix(3, 3, "+d)", "h", "a.js", shown); got.Status != FixProposed {
		t.Errorf("a line that began with + before: %+v", got)
	}
}

func fixRequest() FixRequest {
	return FixRequest{
		Finding: Finding{File: "store.go", Line: 4, EndLine: 4, Category: "injection", Headline: "a < b", Evidence: []string{sinkGo}},
		Proof:   []string{entryGo}, Ecosystems: []files.Ecosystem{files.Go}, Content: storeGo, Budget: 1 << 20, Count: byteCount,
	}
}

func TestProposeFix(t *testing.T) {
	s := &script{replies: []reply{
		ok("```json\n" + `{"line":4,"end_line":4,"replacement":"\tdb.Query(\"SELECT * FROM users WHERE id = ?\", id)","hint":"Bind id."}` + "\n```"),
		{outcome: llm.OutcomeTimedOut},
		ok("I cannot help"),
		ok(`{"line":4,"end_line":4,"hint":"no replacement field"}`),
	}}
	got := ProposeFix(t.Context(), s, fixRequest())
	want := Fix{Status: FixProposed, Line: 4, EndLine: 4, Replacement: "\tdb.Query(\"SELECT * FROM users WHERE id = ?\", id)", Hint: "Bind id."}
	if !got.Asked || got.Outcome != llm.OutcomeOK || got.Fix != want || !got.Cost.Answered || got.Err != nil {
		t.Errorf("got %+v", got)
	}
	if s.systems[0] != FixSystemMessage || s.schemas[0].Name != FixSchemaName {
		t.Error("system message or schema wrong")
	}
	// Whole, and the finding on one line, `<` as it is.
	if !strings.Contains(s.prompts[0], "    1  package app\n") || !strings.Contains(s.prompts[0], "\n    5  }\n") ||
		!strings.Contains(s.prompts[0], "## Finding\n\n{\"file\":\"store.go\",\"line\":4,") || !strings.Contains(s.prompts[0], "a < b") ||
		!strings.Contains(s.prompts[0], `"proof":["id := r.`) {
		t.Errorf("prompt:\n%s", s.prompts[0])
	}
	if got := ProposeFix(t.Context(), s, fixRequest()); !got.Asked || got.Outcome != llm.OutcomeTimedOut || got.Err == nil || !got.Cost.Answered ||
		got.Fix != (Fix{Status: FixFailed, Reason: llm.OutcomeTimedOut.String()}) {
		t.Errorf("failed: %+v", got)
	}
	for range 2 {
		if got := ProposeFix(t.Context(), s, fixRequest()); !got.Asked || got.Outcome != llm.OutcomeUnparseable || got.Err != nil ||
			got.Fix != (Fix{Status: FixFailed, Reason: llm.OutcomeUnparseable.String()}) {
			t.Errorf("unparseable: %+v", got)
		}
	}
}

// Through the real client: the schema goes out strict and draws no warning.
func TestProposeFixThroughTheClient(t *testing.T) {
	c, srv := scanClient(t, `{"line":0,"end_line":0,"replacement":"","hint":"Bind id."}`)
	got := ProposeFix(t.Context(), c, fixRequest())
	if got.Outcome != llm.OutcomeOK || got.Fix.Status != FixHintOnly || len(got.Cost.Warnings) != 0 {
		t.Fatalf("got %+v", got)
	}
	rf, _ := srv.Last().Body["response_format"].(map[string]any)
	js, _ := rf["json_schema"].(map[string]any)
	if js["name"] != FixSchemaName || js["strict"] != true {
		t.Errorf("response_format = %v", rf)
	}
}

// A file over the budget is shown around the finding and its evidence, within
// the budget; a patch outside what was shown is refused.
func TestProposeFixWindowed(t *testing.T) {
	var b strings.Builder
	for n := 1; n <= 500; n++ {
		fmt.Fprintf(&b, "call%d()\n", n)
	}
	req := fixRequest()
	req.Finding = Finding{File: "big.go", Line: 250, EndLine: 251, Evidence: []string{"call250()", "call400()"}}
	req.Content, req.Budget = b.String(), 1000
	s := &script{replies: []reply{
		ok(`{"line":10,"end_line":10,"replacement":"ok()","hint":"h"}`),
		ok(`{"line":251,"end_line":251,"replacement":"ok()","hint":"h"}`),
	}}
	if got := ProposeFix(t.Context(), s, req); got.Fix != (Fix{Status: FixHintOnly, Reason: FixRangeInvalid, Hint: "h"}) {
		t.Errorf("outside the window: %+v", got.Fix)
	}
	if got := ProposeFix(t.Context(), s, req); got.Fix.Status != FixProposed {
		t.Errorf("inside the window: %+v", got.Fix)
	}
	_, file, _ := strings.Cut(s.prompts[0], "\n## File\n\n")
	for _, want := range []string{"  240  call240()", "  250  call250()", "  251  call251()", "…\n", "  400  call400()"} {
		if !strings.Contains(file, want) {
			t.Errorf("windows lack %q:\n%s", want, file)
		}
	}
	if len(file) > req.Budget || strings.Contains(file, "call10()") {
		t.Errorf("%d bytes shown for a budget of %d:\n%s", len(file), req.Budget, file)
	}

	// Not even the finding's line fits, or there is none: no call.
	small, empty := req, req
	small.Budget, empty.Content = 10, ""
	for name, req := range map[string]FixRequest{"nothing fits": small, "empty": empty} {
		if got := ProposeFix(t.Context(), s, req); got.Asked || got.Outcome != llm.OutcomeTooLarge || got.Cost.Answered ||
			got.Fix != (Fix{Status: FixFailed, Reason: llm.OutcomeTooLarge.String()}) || len(s.prompts) != 2 {
			t.Errorf("%s: %+v after %d calls", name, got, len(s.prompts))
		}
	}
}

func TestApplyFix(t *testing.T) {
	fix := func(line, end int, text string) Fix {
		return Fix{Status: FixProposed, Line: line, EndLine: end, Replacement: text}
	}
	for name, c := range map[string]struct {
		content string
		fix     Fix
		want    string
	}{
		"shorter":          {"a\nb\nc\nd\n", fix(2, 3, "x"), "a\nx\nd\n"},
		"longer":           {"a\nb\nc\n", fix(2, 2, "x\ny\n\nz"), "a\nx\ny\n\nz\nc\n"},
		"first to last":    {"a\nb\n", fix(1, 2, "x"), "x\n"},
		"no final newline": {"a\nb", fix(2, 2, "x\ny"), "a\nx\ny"},
		"crlf":             {"a\r\nb\r\nc\r\n", fix(2, 2, "x\ny"), "a\r\nx\r\ny\r\nc\r\n"},
		"past the end":     {"a\n", fix(1, 2, "x"), "a\n"},
		"not proposed":     {"a\n", Fix{Status: FixHintOnly, Line: 1, EndLine: 1, Replacement: "x"}, "a\n"},
	} {
		if got := ApplyFix(c.content, c.fix); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

func TestRenderFixPromptIsOnePass(t *testing.T) {
	const all = "# {fix_file} {fix_finding} {fix_profile} {fix_languages}"
	req := fixRequest()
	req.Profile = "uses {fix_file}"
	req.Finding.Headline = "see {fix_file}"
	shown := []ShownFile{{File: chunk.File{Path: "evil.py", Content: all + "\n"}}}
	got := RenderFixPrompt(prompts.SecurityFix, req, shown)
	if strings.Count(got, "## File: evil.py") != 1 || !strings.Contains(got, "    1  "+all+"\n") ||
		!strings.Contains(got, "see {fix_file}") || !strings.Contains(got, "## Repository profile\n\nuses {fix_file}\n\n## Finding\n") {
		t.Errorf("a placeholder in the input was expanded:\n%s", got)
	}
	req = fixRequest()
	req.Ecosystems = nil
	got = RenderFixPrompt(prompts.SecurityFix, req, []ShownFile{{File: chunk.File{Path: "a.go", Content: "package a\n"}}})
	if m := regexp.MustCompile(`\{[a-z_]+\}`).FindString(got); m != "" || strings.Contains(got, "\n\n\n") {
		t.Errorf("prompt keeps %q or blank-line debris", m)
	}
}

// The caps the prompt names are the ones the code holds the answer to.
func TestFixCapsMatchThePrompt(t *testing.T) {
	for _, want := range []string{
		fmt.Sprintf("at most %d lines replaced", MaxFixRange),
		fmt.Sprintf("at most %d lines of replacement", MaxFixLines),
		fmt.Sprintf("at most %d characters", MaxFixHint),
	} {
		if !strings.Contains(prompts.SecurityFix, want) {
			t.Errorf("the prompt does not say %q", want)
		}
	}
}
