package scan

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/files"
	"github.com/trick77/maloney/internal/prompts"
)

func TestCheckVerdicts(t *testing.T) {
	in := func(id int, category string) Candidate {
		return Candidate{ID: id, Finding: Finding{Category: category}}
	}
	cands := []Candidate{{ID: 1}, {ID: 2}, {ID: 3}, {ID: 4}, {ID: 5}, {ID: 6}, {ID: 7},
		in(8, "ssrf"), in(9, "ssrf"), in(10, "ssrf"), in(11, "injection"), in(12, "hardcoded_secret"), in(13, "unsafe_config")}
	entry := "q := r.URL.Query().Get(\"q\")"
	got := CheckVerdicts(cands, []JudgeVerdict{
		{ID: 1, Verdict: VerdictCritical, Reason: "critical", Proof: []string{entry, sqlLine}},
		{ID: 1, Verdict: VerdictDropped, Reason: "not_a_vulnerability"}, // duplicate: first wins
		{ID: 2, Verdict: VerdictCritical, Reason: "critical", Proof: []string{"exec(evil)", ""}},
		{ID: 3, Verdict: "high", Reason: "limited_impact"},
		{ID: 4, Verdict: VerdictNotCritical, Reason: "too_risky"},
		{ID: 5, Verdict: VerdictCritical, Reason: "limited_impact", Proof: []string{sqlLine}},
		{ID: 6, Verdict: VerdictNotCritical, Reason: "needs_privileged_access"},
		{ID: 99, Verdict: VerdictCritical, Reason: "critical", Proof: []string{sqlLine}}, // unknown id: ignored
		// 7: no verdict at all.
		{ID: 8, Verdict: VerdictDropped, Reason: ReasonNotAttackerControlled},
		{ID: 9, Verdict: VerdictCritical, Reason: ReasonNotAttackerControlled, Proof: []string{sqlLine}},
		{ID: 10, Verdict: VerdictNotCritical, Reason: ReasonNotAttackerControlled},
		{ID: 11, Verdict: VerdictDropped, Reason: ReasonNotAttackerControlled},
		{ID: 12, Verdict: VerdictDropped, Reason: ReasonNotAttackerControlled},
		{ID: 13, Verdict: VerdictDropped, Reason: ReasonNotAttackerControlled},
	}, scanIdx(), Notes{})

	if len(got) != len(cands) {
		t.Fatalf("got %d entries, want one per candidate", len(got))
	}
	for i, c := range cands {
		if got[i].Candidate.ID != c.ID {
			t.Fatalf("entry %d is candidate %d, want input order", i, got[i].Candidate.ID)
		}
	}
	type want struct {
		judged          bool
		verdict, reason string
	}
	for i, w := range []want{
		{true, VerdictCritical, "critical"},
		{true, VerdictNotCritical, ReasonProofNotFound},
		{false, "", ""}, // unknown verdict
		{false, "", ""}, // unknown reason
		{false, "", ""}, // critical without reason critical
		{true, VerdictNotCritical, "needs_privileged_access"},
		{false, "", ""}, // none given
		{true, VerdictDropped, "not_attacker_controlled"},
		{false, "", ""}, // critical, though no attacker feeds it
		{false, "", ""}, // not_attacker_controlled without dropped
		{true, VerdictDropped, "not_attacker_controlled"},
		{false, "", ""}, // a checked-in secret needs no input
		{false, "", ""}, // nor does a setting
	} {
		g := got[i]
		if g.Judged != w.judged || g.Verdict != w.verdict || g.Reason != w.reason {
			t.Errorf("candidate %d = %+v, want %+v", g.Candidate.ID, g, w)
		}
	}
	if len(got[0].Proof) != 2 {
		t.Errorf("a critical verdict keeps its proof: %+v", got[0])
	}
}

// A critical verdict's proof may quote any shown file, with the matcher's
// forgiveness (a copied gutter).
func TestCheckVerdictsProofInAnyFile(t *testing.T) {
	got := CheckVerdicts([]Candidate{{ID: 1}}, []JudgeVerdict{
		{ID: 1, Verdict: VerdictCritical, Reason: "critical", Proof: []string{"   11  password: hunter2hunter2"}},
	}, scanIdx(), Notes{})
	if got[0].Verdict != VerdictCritical {
		t.Errorf("got %+v", got[0])
	}
}

// An entry of several real lines is a proof.
func TestProofShownOverTwoLines(t *testing.T) {
	if !proofShown([]string{"q := r.URL.Query().Get(\"q\")\n" + sqlLine}, scanIdx()) {
		t.Error("two real lines in one entry are no proof")
	}
}

// A proof of bare diff markers or gutters quotes no line, though stripped it
// would hash like a blank one, and a real bracket does not vouch for an
// invented line beside it: the critical verdict is lowered.
func TestCheckVerdictsNoProof(t *testing.T) {
	for _, proof := range [][]string{{"-"}, {"+", "    2  "}, {"invented()\n}"}} {
		got := CheckVerdicts([]Candidate{{ID: 1}}, []JudgeVerdict{
			{ID: 1, Verdict: VerdictCritical, Reason: "critical", Proof: proof},
		}, scanIdx(), Notes{})
		if got[0].Verdict != VerdictNotCritical || got[0].Reason != ReasonProofNotFound {
			t.Errorf("proof %q: got %+v, want not_critical/%s", proof, got[0], ReasonProofNotFound)
		}
	}
}

func TestJudgePaths(t *testing.T) {
	c := func(id int, file string) Candidate { return Candidate{ID: id, Finding: Finding{File: file}} }
	paths, in, left := judgePaths([]Candidate{c(1, "a"), c(2, "b"), c(3, "a"), c(4, "c"), c(5, "b")}, 2)
	if !slices.Equal(paths, []string{"a", "b"}) || left != 1 {
		t.Errorf("paths %v left %d", paths, left)
	}
	var ids []int
	for _, x := range in {
		ids = append(ids, x.ID)
	}
	if !slices.Equal(ids, []int{1, 2, 3, 5}) {
		t.Errorf("in = %v", ids)
	}
}

// numberedLines is "<p>-001\n".."<p>-<n>\n".
func numberedLines(p string, n int) string {
	var b strings.Builder
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, "%s-%03d\n", p, i)
	}
	return b.String()
}

func TestJudgeWindows(t *testing.T) {
	content := numberedLines("x", 100)
	type win struct{ start, end int }
	tests := []struct {
		name  string
		spans [][2]int
		n     int
		want  []win
	}{
		{"one span", [][2]int{{50, 52}}, 10, []win{{40, 62}}},
		{"clamped at both ends", [][2]int{{3, 98}}, 10, []win{{1, 100}}},
		{"overlapping merge", [][2]int{{30, 30}, {45, 45}}, 10, []win{{20, 55}}},
		{"touching merge", [][2]int{{10, 10}, {31, 31}}, 10, []win{{1, 41}}},
		{"apart, file order", [][2]int{{80, 80}, {20, 20}}, 5, []win{{15, 25}, {75, 85}}},
		{"end before line counts as the line", [][2]int{{50, 0}}, 2, []win{{48, 52}}},
		{"past the end shows nothing", [][2]int{{200, 200}}, 5, nil},
		{"nested", [][2]int{{10, 90}, {50, 50}}, 5, []win{{5, 95}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := judgeWindows("x.go", content, tt.spans, tt.n)
			var ws []win
			for _, f := range got {
				ls := splitLines(f.Content)
				if f.Path != "x.go" {
					t.Errorf("path = %q", f.Path)
				}
				if first := fmt.Sprintf("x-%03d\n", f.StartLine); ls[0] != first {
					t.Errorf("window at %d starts with %q", f.StartLine, ls[0])
				}
				ws = append(ws, win{f.StartLine, f.StartLine + len(ls) - 1})
			}
			if !slices.Equal(ws, tt.want) {
				t.Errorf("windows = %v, want %v", ws, tt.want)
			}
		})
	}
	// A bogus end_line shows MaxSpan lines past the line, not the file.
	big := numberedLines("x", 999)
	got := judgeWindows("x.go", big, [][2]int{{10, 999_999}}, 5)
	if len(got) != 1 {
		t.Fatalf("capped span = %d windows", len(got))
	}
	// Lines 5 .. 10+MaxSpan+5.
	if n := len(splitLines(got[0].Content)); got[0].StartLine != 5 || n != MaxSpan+11 {
		t.Errorf("capped span window at %d, %d lines", got[0].StartLine, n)
	}
	if got := judgeWindows("e.go", "", [][2]int{{1, 1}}, 5); got != nil {
		t.Errorf("empty file = %v", got)
	}
	if got := judgeWindows("n.go", "a\nb", [][2]int{{2, 2}}, 0); len(got) != 1 || got[0].Content != "b" {
		t.Errorf("no final newline = %+v", got)
	}
}

func TestRenderCandidates(t *testing.T) {
	got := RenderCandidates([]Candidate{
		{ID: 1, Finding: Finding{File: "a.go", Line: 2, EndLine: 3, Category: "ssrf", Headline: "h <b>",
			Explanation: "two\nlines", Attack: "a", Evidence: []string{"x"}, Related: []string{"Svc"}}},
		{ID: 2, Finding: Finding{File: "b.go", Category: "xss"}},
	})
	lines := strings.Split(got, "\n")
	if len(lines) != 2 {
		t.Fatalf("one candidate per line, got:\n%s", got)
	}
	if lines[0] != `{"id":1,"file":"a.go","line":2,"end_line":3,"category":"ssrf","headline":"h <b>","explanation":"two\nlines","attack":"a","evidence":["x"]}` {
		t.Errorf("line 1 = %s", lines[0])
	}
	if !strings.Contains(lines[1], `"evidence":[]`) {
		t.Errorf("line 2 = %s", lines[1])
	}
	if RenderCandidates(nil) != "_None._" {
		t.Error("no candidates says so")
	}
}

// The lists match the prompt's own, in order: the schema enums are them.
func TestJudgeEnumsMatchThePrompt(t *testing.T) {
	sec := prompts.SecurityJudge[strings.Index(prompts.SecurityJudge, "## Reasons"):]
	sec = sec[:strings.Index(sec, "## Proof")]
	var got []string
	for _, m := range regexp.MustCompile("(?m)^- `([a-z_]+)`:").FindAllStringSubmatch(sec, -1) {
		got = append(got, m[1])
	}
	if !slices.Equal(got, JudgeReasons) {
		t.Errorf("security_judge.txt reasons = %v, JudgeReasons = %v", got, JudgeReasons)
	}
	for _, v := range JudgeVerdicts {
		if !strings.Contains(prompts.SecurityJudge, "`"+v+"`") {
			t.Errorf("verdict %q is not in security_judge.txt", v)
		}
	}
}

// The prompt names the input-driven categories twice, both times the ones
// CheckVerdicts accepts not_attacker_controlled for.
func TestInputCategoriesMatchThePrompt(t *testing.T) {
	want := slices.Sorted(slices.Values(inputCategories))
	for name, re := range map[string]string{
		"section": "\n## Attacker-controlled input\n\n([^.\n]*) need input an attacker controls\\.",
		"reason":  "\n- `" + ReasonNotAttackerControlled + "`: only for ([^:\n]*):",
	} {
		m := regexp.MustCompile(re).FindStringSubmatch(prompts.SecurityJudge)
		if m == nil {
			t.Errorf("%s: security_judge.txt names no categories", name)
			continue
		}
		var got []string
		for _, id := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(m[1], -1) {
			got = append(got, id[1])
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: security_judge.txt names %v, inputCategories = %v", name, got, want)
		}
	}
}

// Every category has one check line, but hardcoded_secret, whose rules the
// verdicts and reasons already carry.
func TestJudgeChecksCoverTheCategories(t *testing.T) {
	_, sec, ok := strings.Cut(prompts.SecurityJudge, "\n## Checks per category\n")
	if !ok {
		t.Fatal("security_judge.txt has no checks section")
	}
	sec, _, _ = strings.Cut(sec, "\n## ")
	var got []string
	for _, m := range regexp.MustCompile("(?m)^- `([^`]+)`:").FindAllStringSubmatch(sec, -1) {
		got = append(got, m[1])
	}
	want := slices.DeleteFunc(slices.Clone(Categories), func(c string) bool { return c == "hardcoded_secret" })
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("checks for %v, want one each for %v", got, want)
	}
}

func TestParseSecurityJudge(t *testing.T) {
	got, ok := ParseSecurityJudge("```json\n" + `{"verdicts":[{"id":1,"verdict":" critical ","reason":"critical","proof":["a","b"]},` +
		`{"id":"x","verdict":"dropped","reason":"test_or_example","proof":[]}],` +
		`"needs":[{"id":2,"names":["UserRepository"," ","a\nb","UserRepository","s1","s2","s3","s4","s5"]},` +
		`{"id":2,"names":["Other"]},{"id":3,"names":[""]}]}` + "\n```")
	if !ok {
		t.Fatal("unparseable")
	}
	wantV := []JudgeVerdict{
		{ID: 1, Verdict: "critical", Reason: "critical", Proof: []string{"a", "b"}},
		{ID: -1, Verdict: "dropped", Reason: "test_or_example", Proof: []string{}},
	}
	if fmt.Sprint(got.Verdicts) != fmt.Sprint(wantV) {
		t.Errorf("verdicts = %+v", got.Verdicts)
	}
	// Names cleaned and capped, the first need per id kept, an empty one dropped.
	wantN := []JudgeNeed{{ID: 2, Names: []string{"UserRepository", "s1", "s2", "s3", "s4"}}}
	if fmt.Sprint(got.Needs) != fmt.Sprint(wantN) {
		t.Errorf("needs = %+v", got.Needs)
	}
	if got, ok := ParseSecurityJudge(`{"verdicts":[]}`); !ok || got.Needs != nil || got.Verdicts == nil {
		t.Errorf("needs are optional: %+v %v", got, ok)
	}
	for _, body := range []string{`{"findings":[]}`, "", "not json", `{"verdicts":null}`} {
		if _, ok := ParseSecurityJudge(body); ok {
			t.Errorf("%q parsed", body)
		}
	}
}

func TestJudgeSchema(t *testing.T) {
	s := fmt.Sprint(JudgeSchema(Notes{}).Schema)
	if !strings.Contains(s, "placeholder_secret") || !strings.Contains(s, "not_attacker_controlled") || !strings.Contains(s, "not_critical") ||
		!strings.Contains(s, "required:[verdicts needs]") || !strings.Contains(s, "names:map[items:map[type:string] maxItems:5 type:array]") {
		t.Errorf("schema = %s", s)
	}
	if JudgeSchema(Notes{}).Name != JudgeSchemaName {
		t.Error("schema name")
	}
	// The reason the notes bring is offered with them alone.
	if strings.Contains(s, ReasonTeamNotes) || !strings.Contains(fmt.Sprint(JudgeSchema(NewNotes("Internal.")).Schema), ReasonTeamNotes) {
		t.Errorf("%s belongs in the schema with notes only", ReasonTeamNotes)
	}
}

// One substitution pass: a file or a candidate naming a placeholder stays
// literal, and each real block appears exactly once.
func TestRenderSecurityJudgePromptIsOnePass(t *testing.T) {
	shown := []ShownFile{{File: chunk.File{Path: "evil.py", Content: "# {judge_files} {judge_candidates} {judge_profile} {judge_languages}\n"}}}
	cands := []Candidate{{ID: 1, Finding: Finding{File: "evil.py", Line: 1, EndLine: 1, Category: "xss",
		Headline: "see {judge_files}", Evidence: []string{"# {judge_candidates}"}}}}
	got := RenderSecurityJudgePrompt("L={judge_languages}P={judge_profile}C={judge_candidates}\nF={judge_files}",
		"uses Flask", Notes{}, []files.Ecosystem{files.Python}, cands, shown)
	if n := strings.Count(got, "## File: evil.py"); n != 1 {
		t.Errorf("the files block appears %d times:\n%s", n, got)
	}
	if strings.Count(got, `"id":1`) != 1 || strings.Count(got, "uses Flask") != 1 || strings.Count(got, "### Python") != 1 ||
		!strings.Contains(got, "see {judge_files}") || !strings.Contains(got, "# {judge_files} {judge_candidates} {judge_profile}") {
		t.Errorf("a placeholder in the input was expanded:\n%s", got)
	}
}

// Against the real template nothing of the form {placeholder} is left, the
// profile sits below the untrusted line and the language notes above it.
func TestRenderSecurityJudgePromptFillsTheRealTemplate(t *testing.T) {
	left := regexp.MustCompile(`\{[a-z_]+\}`)
	shown := []ShownFile{{File: chunk.File{Path: "a.go", Content: "package a\n"}}}
	cands := []Candidate{{ID: 1, Finding: Finding{File: "a.go"}}}
	for name, got := range map[string]string{
		"blocks":    RenderSecurityJudgePrompt(prompts.SecurityJudge, "Spring Boot", Notes{}, []files.Ecosystem{files.Java}, cands, shown),
		"no blocks": RenderSecurityJudgePrompt(prompts.SecurityJudge, "", Notes{}, nil, cands, shown),
	} {
		if m := left.FindString(got); m != "" {
			t.Errorf("%s: prompt keeps %s", name, m)
		}
		if !strings.Contains(got, "    1  package a") || strings.Contains(got, "\n\n\n") {
			t.Errorf("%s: files block missing or blank-line debris", name)
		}
	}
	with := RenderSecurityJudgePrompt(prompts.SecurityJudge, "Spring Boot", Notes{}, []files.Ecosystem{files.Java}, cands, shown)
	untrusted := strings.Index(with, "## Untrusted input")
	if i := strings.Index(with, "## Repository profile\n\nSpring Boot\n\n## Candidates"); i < untrusted {
		t.Error("the profile is not below the untrusted input line")
	}
	if i := strings.Index(with, "## Language notes"); i < 0 || i > untrusted {
		t.Error("the language notes are not above the untrusted input line")
	}
}
