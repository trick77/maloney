package evals

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/trick77/toolkit/llmwire"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
)

func corpus(t *testing.T) []Case {
	t.Helper()
	cases, err := LoadCorpus()
	if err != nil {
		t.Fatal(err)
	}
	return cases
}

func TestLoadCorpus_coversEveryCategory(t *testing.T) {
	t.Parallel()
	seeded := map[string]bool{}
	controls, critical, notCritical := 0, 0, 0
	for _, c := range corpus(t) {
		if c.Control() {
			controls++
		}
		for _, e := range c.Expected {
			seeded[e.Category] = true
			if e.Critical {
				critical++
			} else {
				notCritical++
			}
		}
	}
	for _, cat := range scan.Categories {
		if !seeded[cat] {
			t.Errorf("no case seeds %s", cat)
		}
	}
	if controls == 0 || critical == 0 || notCritical == 0 {
		t.Errorf("%d controls, %d critical and %d non-critical entries: want each", controls, critical, notCritical)
	}
}

// toy is a 40-line file whose line n reads "line n".
func toy() Case {
	var b strings.Builder
	for i := 1; i <= 40; i++ {
		fmt.Fprintf(&b, "line %d\n", i)
	}
	return Case{Name: "toy", Description: "toy", Files: []File{{Path: "a.go", Content: b.String()}},
		Expected: []Expectation{
			{ID: "crit", File: "a.go", Lines: [2]int{10, 12}, Category: "injection", Critical: true, Headline: "h", Attack: "a", Why: "w"},
			{ID: "minor", File: "a.go", Lines: [2]int{30, 30}, Category: "xss", Headline: "h", Attack: "a", Why: "w"},
		}}
}

// toyRecheck is toy with two earlier findings, one that holds and one fixed;
// each has a line that is gone.
func toyRecheck() Case {
	c := toy()
	c.Recheck = []Rechecked{
		{ID: "open", File: "a.go", Line: 5, EndLine: 7, Category: "ssrf", Headline: "still open", Attack: "a",
			Evidence: []string{"line 20", "gone", "line 22"}, Holds: true, Why: "w"},
		{ID: "fixed", File: "a.go", Line: 35, EndLine: 36, Category: "injection", Headline: "fixed since", Attack: "a",
			Evidence: []string{"line 35", "gone"}, Why: "w"},
	}
	return c
}

func TestCheckCase(t *testing.T) {
	t.Parallel()
	for _, c := range []Case{toy(), toyRecheck()} {
		if err := CheckCase(c); err != nil {
			t.Fatal(err)
		}
	}
	for name, mutate := range map[string]func(*Case){
		"line past the end": func(c *Case) { c.Expected[0].Lines = [2]int{39, 41} },
		"reversed lines":    func(c *Case) { c.Expected[0].Lines = [2]int{12, 10} },
		"unknown file":      func(c *Case) { c.Expected[0].File = "b.go" },
		"also in an unknown file": func(c *Case) {
			c.Expected[0].Also = []Anchor{{File: "b.go", Lines: [2]int{1, 1}}}
		},
		"also past the end": func(c *Case) {
			c.Expected[0].Also = []Anchor{{File: "a.go", Lines: [2]int{20, 20}}, {File: "a.go", Lines: [2]int{40, 41}}}
		},
		"also without lines":         func(c *Case) { c.Expected[0].Also = []Anchor{{File: "a.go"}} },
		"related to an unknown file": func(c *Case) { c.Expected[0].Related = []string{"b.go"} },
		"related to its own file":    func(c *Case) { c.Expected[0].Related = []string{"a.go"} },
		"too many related": func(c *Case) {
			for i := range scan.MaxRelated + 1 {
				p := fmt.Sprintf("b%d.go", i)
				c.Files = append(c.Files, File{Path: p, Content: "x\n"})
				c.Expected[0].Related = append(c.Expected[0].Related, p)
			}
		},
		"unknown category": func(c *Case) { c.Expected[0].Category = "dos" },
		"duplicate id":     func(c *Case) { c.Expected[1].ID = "crit" },
		"no why":           func(c *Case) { c.Expected[0].Why = " " },
		"duplicate path":   func(c *Case) { c.Files = append(c.Files, c.Files[0]) },
		"critical bait":    func(c *Case) { c.JudgeCandidates, c.Expected = c.Expected, nil },
		"blank context":    func(c *Case) { c.Context = " \n" },
		"cut context":      func(c *Case) { c.Context = strings.Repeat("x", scan.MaxNotes+1) },

		"recheck without an id":           func(c *Case) { c.Recheck[0].ID = "" },
		"recheck under an expected id":    func(c *Case) { c.Recheck[0].ID = "crit" },
		"recheck id twice":                func(c *Case) { c.Recheck = append(c.Recheck, c.Recheck[0]) },
		"recheck in an unknown file":      func(c *Case) { c.Recheck[0].File = "b.go" },
		"recheck related to its own file": func(c *Case) { c.Recheck[0].Related = []string{"a.go"} },
		"recheck of an unknown category":  func(c *Case) { c.Recheck[0].Category = "dos" },
		"recheck without a why":           func(c *Case) { c.Recheck[0].Why = "" },
		"recheck with reversed lines":     func(c *Case) { c.Recheck[0].EndLine = 1 },
		"recheck without evidence":        func(c *Case) { c.Recheck[0].Evidence = nil },
		"recheck with too much evidence": func(c *Case) {
			c.Recheck[0].Evidence = slices.Repeat([]string{"line 20"}, scan.MaxEvidence+1)
		},
		"recheck whose evidence is gone": func(c *Case) { c.Recheck[0].Evidence = []string{"gone", "gone too"} },
	} {
		c := toyRecheck()
		mutate(&c)
		if CheckCase(c) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func at(line int, category string) scan.Finding {
	return scan.Finding{File: "a.go", Line: line, EndLine: line, Category: category, Headline: "h",
		Evidence: []string{fmt.Sprintf("line %d", line)}}
}

func TestScore_scan(t *testing.T) {
	t.Parallel()
	invented := at(11, "injection")
	invented.Evidence = []string{"not in the file"}
	for _, tc := range []struct {
		name                   string
		findings               []scan.Finding
		caught                 []string
		extra, catMisses, reps int
		dropped                []string
	}{
		{name: "inside", findings: []scan.Finding{at(11, "injection")}, caught: []string{"crit"}},
		{name: "window edge after", findings: []scan.Finding{at(17, "injection")}, caught: []string{"crit"}},
		{name: "window edge before", findings: []scan.Finding{at(5, "injection")}, caught: []string{"crit"}},
		{name: "past the window", findings: []scan.Finding{at(18, "injection")}, extra: 1},
		{name: "category miss", findings: []scan.Finding{at(10, "ssrf")}, extra: 1, catMisses: 1},
		{name: "both", findings: []scan.Finding{at(12, "injection"), at(31, "xss")}, caught: []string{"crit", "minor"}},
		{name: "a repeat's category counts", findings: []scan.Finding{at(11, "data_exposure"), at(11, "injection")},
			caught: []string{"crit"}, reps: 1},
		{name: "dropped", findings: []scan.Finding{invented}, dropped: []string{scan.DropEvidenceNotFound}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := toy()
			ans := scan.Settle(tc.findings, scan.IndexFiles(chunkFiles(c.Files)))
			r := score(c, false, ans, make([]scan.JudgedCandidate, len(ans.Kept)))
			var dropped []string
			for _, d := range r.Dropped {
				dropped = append(dropped, d.Reason)
			}
			if !slices.Equal(r.Caught, tc.caught) || r.Extra != tc.extra || r.CategoryMisses != tc.catMisses ||
				r.Repeats != tc.reps || !slices.Equal(dropped, tc.dropped) {
				t.Errorf("got %+v", r)
			}
			if len(r.Missed)+len(r.Caught) != r.Seeded {
				t.Errorf("missed %v caught %v of %d", r.Missed, r.Caught, r.Seeded)
			}
		})
	}
}

func TestScore_droppedKeepsItsText(t *testing.T) {
	t.Parallel()
	f := at(11, "injection")
	f.Explanation, f.Attack, f.Evidence = "e", "a", []string{"not in the file"}
	c := toy()
	r := score(c, false, scan.Settle([]scan.Finding{f}, scan.IndexFiles(chunkFiles(c.Files))), nil)
	if len(r.Dropped) != 1 {
		t.Fatalf("dropped %+v", r.Dropped)
	}
	if d := r.Dropped[0]; d.Headline != "h" || d.Explanation != "e" || d.Attack != "a" || !slices.Equal(d.Evidence, f.Evidence) {
		t.Errorf("got %+v, want the finding's text", d)
	}
}

func TestScore_judge(t *testing.T) {
	t.Parallel()
	c := toy()
	ans := scan.Settle([]scan.Finding{at(11, "injection"), at(30, "xss"), at(20, "ssrf")}, scan.IndexFiles(chunkFiles(c.Files)))
	critical := scan.JudgedCandidate{Verdict: scan.VerdictCritical, Reason: "critical", Judged: true}
	r := score(c, false, ans, []scan.JudgedCandidate{critical, critical, {}})
	if !slices.Equal(r.CriticalCaught, []string{"crit"}) || r.CriticalExpected != 1 || r.CriticalFalse != 1 || r.Unjudged != 1 {
		t.Errorf("critical caught %v of %d, false %d, unjudged %d; want [crit] of 1, 1, 1",
			r.CriticalCaught, r.CriticalExpected, r.CriticalFalse, r.Unjudged)
	}
}

func TestScore_also(t *testing.T) {
	t.Parallel()
	c := toy()
	c.Files = append(c.Files, File{Path: "b.go", Content: c.Files[0].Content})
	c.Expected[0].Also = []Anchor{{File: "b.go", Lines: [2]int{20, 22}}}
	if err := CheckCase(c); err != nil {
		t.Fatal(err)
	}
	inB := func(line int, category string) scan.Finding {
		f := at(line, category)
		f.File = "b.go"
		return f
	}
	for _, tc := range []struct {
		name                        string
		findings                    []scan.Finding
		caught                      []string
		extra, catMisses, falseCrit int
	}{
		{"main place", []scan.Finding{at(11, "injection")}, []string{"crit"}, 0, 0, 0},
		{"other place", []scan.Finding{inB(21, "injection")}, []string{"crit"}, 0, 0, 0},
		{"other place, window edge", []scan.Finding{inB(27, "injection")}, []string{"crit"}, 0, 0, 0},
		{"other place, past the window", []scan.Finding{inB(28, "injection")}, nil, 1, 0, 1},
		{"main place's lines in the other file", []scan.Finding{inB(11, "injection")}, nil, 1, 0, 1},
		{"other place, category miss", []scan.Finding{inB(21, "ssrf")}, nil, 1, 1, 1},
		{"both places are one catch", []scan.Finding{at(11, "injection"), inB(21, "injection")}, []string{"crit"}, 0, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ans := scan.Settle(tc.findings, scan.IndexFiles(chunkFiles(c.Files)))
			judged := make([]scan.JudgedCandidate, len(ans.Kept))
			for i := range judged {
				judged[i] = scan.JudgedCandidate{Verdict: scan.VerdictCritical, Reason: "critical", Judged: true}
			}
			r := score(c, false, ans, judged)
			if len(ans.Kept) != len(tc.findings) || !slices.Equal(r.Caught, tc.caught) || !slices.Equal(r.CriticalCaught, tc.caught) ||
				r.Extra != tc.extra || r.CategoryMisses != tc.catMisses || r.CriticalFalse != tc.falseCrit {
				t.Errorf("got %+v", r)
			}
		})
	}
	if cands, _ := aloneCandidates(c); len(cands) != 2 || cands[0].Finding.File != "a.go" {
		t.Errorf("judge alone gets %+v, want the main place only", cands)
	}
}

// fakeAsker answers as the corpus says: every expected entry a finding, every
// candidate rated as its case has it, or critical with allCritical, and every
// fixed finding of a recheck dropped. outcome, when not OK, is every call's.
type fakeAsker struct {
	cases       []Case
	allCritical bool
	outcome     llm.Outcome
}

func (f fakeAsker) Ask(_ context.Context, _, user string, schema llm.Schema) (string, llm.CallCost, llm.Outcome, error) {
	if f.outcome != llm.OutcomeOK {
		return "", llm.CallCost{}, f.outcome, errors.New("no answer")
	}
	type obj = map[string]any
	var answer obj
	if schema.Name == scan.SchemaName {
		findings := []obj{}
		for _, c := range f.cases {
			if !strings.Contains(user, chunk.Render(chunkFiles(c.Files))) {
				continue
			}
			cands, _ := aloneCandidates(c)
			for _, cd := range cands[:len(c.Expected)] {
				x := cd.Finding
				findings = append(findings, obj{"file": x.File, "line": x.Line, "end_line": x.EndLine, "category": x.Category,
					"headline": x.Headline, "explanation": x.Explanation, "attack": x.Attack, "evidence": x.Evidence, "related": []string{}})
			}
		}
		answer = obj{"findings": findings}
	} else {
		verdicts := []obj{}
		for _, c := range f.cases {
			for _, e := range slices.Concat(c.Expected, c.JudgeCandidates) {
				for _, cd := range candidatesIn(user) {
					if cd.Headline != e.Headline {
						continue
					}
					v := obj{"id": cd.ID, "verdict": scan.VerdictNotCritical, "reason": "limited_impact", "proof": []string{}}
					if e.Critical || f.allCritical {
						v = obj{"id": cd.ID, "verdict": scan.VerdictCritical, "reason": "critical", "proof": cd.Evidence}
					}
					verdicts = append(verdicts, v)
				}
			}
			for _, cd := range candidatesIn(user) {
				for _, e := range c.Recheck {
					if cd.Headline != e.Headline {
						continue
					}
					v := obj{"id": cd.ID, "verdict": scan.VerdictDropped, "reason": "not_a_vulnerability", "proof": []string{}}
					if e.Holds {
						v["verdict"], v["reason"] = scan.VerdictNotCritical, "limited_impact"
					}
					verdicts = append(verdicts, v)
				}
			}
		}
		answer = obj{"verdicts": verdicts, "needs": []obj{}}
	}
	blob, err := json.Marshal(answer)
	return string(blob), llm.CallCost{Answered: true}, llm.OutcomeOK, err
}

// shownCandidate is a candidate as a judge prompt lists it.
type shownCandidate struct {
	ID       int      `json:"id"`
	Line     int      `json:"line"`
	EndLine  int      `json:"end_line"`
	Headline string   `json:"headline"`
	Evidence []string `json:"evidence"`
}

// candidatesIn are the candidates of a judge prompt.
func candidatesIn(user string) []shownCandidate {
	var out []shownCandidate
	for line := range strings.SplitSeq(user, "\n") {
		var cd shownCandidate
		if json.Unmarshal([]byte(line), &cd) == nil && cd.Headline != "" {
			out = append(out, cd)
		}
	}
	return out
}

func options(a scan.Asker) Options {
	return Options{Asker: a, Count: func(s string) int { return len(s) / 4 }, Budget: 100_000, Parallel: 4}
}

func TestRun_perfect(t *testing.T) {
	t.Parallel()
	cases := corpus(t)
	r, err := Run(t.Context(), options(fakeAsker{cases: cases}), cases)
	if err != nil {
		t.Fatal(err)
	}
	tt := r.Totals
	if tt.Seeded == 0 || tt.Caught != tt.Seeded || tt.Extra != 0 || len(tt.Dropped) != 0 || tt.Unjudged != 0 ||
		tt.CriticalCaught != tt.CriticalExpected || tt.Alone <= tt.Seeded || tt.AloneAgree != tt.Alone {
		t.Errorf("totals %+v", tt)
	}
	if tt.RecheckHold == 0 || tt.RecheckHeld != tt.RecheckHold || tt.RecheckClear == 0 || tt.RecheckCleared != tt.RecheckClear {
		t.Errorf("rechecks: %+v", tt)
	}
	if err := errors.Join(r.ErrWrong(), r.ErrIncomplete()); err != nil {
		t.Error(err)
	}
	var out strings.Builder
	r.Write(&out)
	if !strings.Contains(out.String(), fmt.Sprintf("scan: %d of %d (100%%) seeded caught", tt.Seeded, tt.Seeded)) {
		t.Errorf("report:\n%s", out.String())
	}
}

// recorder keeps the prompts it passes on.
type recorder struct {
	scan.Asker
	mu      sync.Mutex
	prompts []string
}

func (r *recorder) Ask(ctx context.Context, system, user string, schema llm.Schema) (string, llm.CallCost, llm.Outcome, error) {
	r.mu.Lock()
	r.prompts = append(r.prompts, user)
	r.mu.Unlock()
	return r.Asker.Ask(ctx, system, user, schema)
}

// The scan, its judge and the judge alone all show the case's context.
func TestRun_context(t *testing.T) {
	t.Parallel()
	for _, notes := range []string{"", "Only the batch network."} {
		c := toy()
		c.Context = notes
		r := &recorder{Asker: fakeAsker{cases: []Case{c}}}
		if _, err := Run(t.Context(), options(r), []Case{c}); err != nil {
			t.Fatal(err)
		}
		if len(r.prompts) != 3 {
			t.Fatalf("%d calls, want scan, judge and judge alone", len(r.prompts))
		}
		for i, p := range r.prompts {
			if strings.Contains(p, "\n> Only the batch network.\n") != (notes != "") {
				t.Errorf("context %q, call %d: notes shown or missing", notes, i)
			}
		}
	}
}

// The judge alone sees a claim's related files in its first call, as a scan's
// finding would show them, and no other file of the case.
func TestJudgeAlone_showsRelatedFiles(t *testing.T) {
	t.Parallel()
	for _, c := range corpus(t) {
		exps := slices.Concat(c.Expected, c.JudgeCandidates)
		if !slices.ContainsFunc(exps, func(e Expectation) bool { return len(e.Related) > 0 }) {
			continue
		}
		r := &recorder{Asker: fakeAsker{cases: []Case{c}}}
		opt := options(r)
		ch, err := newChunk(opt, c.Files)
		if err != nil {
			t.Fatal(err)
		}
		if judgeAlone(t.Context(), opt, c, ch); len(r.prompts) != 1 {
			t.Fatalf("%s: %d calls, want 1", c.Name, len(r.prompts))
		}
		for _, f := range c.Files {
			want := slices.ContainsFunc(exps, func(e Expectation) bool { return e.File == f.Path || slices.Contains(e.Related, f.Path) })
			if got := strings.Contains(r.prompts[0], "\n## File: "+f.Path+"\n"); got != want {
				t.Errorf("%s: %s shown %v, want %v", c.Name, f.Path, got, want)
			}
		}
	}
}

// recheckOf is the recheck alone of c, answered by a.
func recheckOf(t *testing.T, c Case, a scan.Asker) CaseResult {
	t.Helper()
	opt := options(a)
	ch, err := newChunk(opt, c.Files)
	if err != nil {
		t.Fatal(err)
	}
	cands, err := recheckCandidates(c)
	if err != nil {
		t.Fatal(err)
	}
	r := CaseResult{Case: c.Name}
	r.Recheck, r.JudgeRecheck = recheck(t.Context(), opt, c, ch, cands)
	return r
}

func TestRecheck_verdicts(t *testing.T) {
	t.Parallel()
	verdict := func(id int, verdict, reason string) string {
		return fmt.Sprintf(`{"id": %d, "verdict": %q, "reason": %q, "proof": []}`, id, verdict, reason)
	}
	dropped, minor := "not_a_vulnerability", "limited_impact"
	for _, tc := range []struct {
		name          string
		verdicts      []string // of "open", then "fixed"
		held, cleared int
		printed       []string
	}{
		{"as the case has it", []string{verdict(1, scan.VerdictNotCritical, minor), verdict(2, scan.VerdictDropped, dropped)}, 1, 1, nil},
		{"the wrong way round", []string{verdict(1, scan.VerdictDropped, dropped), verdict(2, scan.VerdictNotCritical, minor)}, 0, 0,
			[]string{`recheck toy/open: "dropped" (not_a_vulnerability), case says held`,
				`recheck toy/fixed: "not_critical" (limited_impact), case says cleared`}},
		// Undecided, which production holds.
		{"left open", nil, 1, 0, []string{`recheck toy/fixed: "not_critical" (undecided), case says cleared`}},
		{"unproven critical", []string{verdict(1, scan.VerdictCritical, scan.VerdictCritical), verdict(2, scan.VerdictDropped, dropped)}, 1, 1, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := &script{answers: []answer{{content: `{"verdicts": [` + strings.Join(tc.verdicts, ",") + `], "needs": []}`}}}
			r := Report{Cases: []CaseResult{recheckOf(t, toyRecheck(), a)}}
			r.Totals = r.tally()
			if tt := r.Totals; tt.RecheckHold != 1 || tt.RecheckClear != 1 || tt.RecheckHeld != tc.held || tt.RecheckCleared != tc.cleared {
				t.Errorf("totals %+v", tt)
			}
			if err := errors.Join(r.ErrWrong(), r.ErrIncomplete()); err != nil {
				t.Errorf("a recheck is reported, never an error: %v", err)
			}
			var out strings.Builder
			r.Write(&out)
			for _, want := range append(tc.printed, fmt.Sprintf("\nrecheck: held %d of 1, cleared %d of 1\n", tc.held, tc.cleared)) {
				if !strings.Contains(out.String(), want) {
					t.Errorf("no %q in:\n%s", want, out.String())
				}
			}
			if n := strings.Count(out.String(), "  recheck "); n != len(tc.printed) {
				t.Errorf("%d entries printed, want %d:\n%s", n, len(tc.printed), out.String())
			}
		})
	}
}

// A recheck that got no answer neither holds nor clears, and the run is
// incomplete.
func TestRecheck_noAnswer(t *testing.T) {
	t.Parallel()
	r := Report{Cases: []CaseResult{recheckOf(t, toyRecheck(), fakeAsker{outcome: llm.OutcomeTimedOut})}}
	if tt := r.tally(); tt.RecheckHold != 1 || tt.RecheckClear != 1 || tt.RecheckHeld != 0 || tt.RecheckCleared != 0 {
		t.Errorf("totals %+v", tt)
	}
	if err := r.ErrIncomplete(); err == nil || !strings.Contains(err.Error(), "toy: recheck ") {
		t.Errorf("incomplete: %v", err)
	}
}

// The judge gets an earlier finding where it is now, with the quoted lines
// that still stand, and the files it names.
func TestRecheck_candidateAsItStands(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]shownCandidate{
		"recheck-go-export-check-added": {Line: 23, EndLine: 37, Evidence: []string{
			"\tid, err := strconv.ParseInt(r.PathValue(\"id\"), 10, 64)", "\texport, err := h.Store.Export(r.Context(), id)"}},
		"recheck-python-upload-sink-rewritten": {Line: 21, EndLine: 21, Evidence: []string{`    name = request.args.get("name", "")`}},
		"recheck-java-report-idor-moved": {Line: 43, EndLine: 46, Evidence: []string{
			`    @GetMapping("/{id}")`, `        return reports.findById(id)`}},
		"recheck-ts-admin-sort-still-open": {Line: 18, EndLine: 20, Evidence: []string{
			`  const sort = String(req.query.sort ?? "created_at");`,
			`    "SELECT id, customer, total, created_at FROM orders ORDER BY " + sort + " DESC LIMIT 200",`}},
	} {
		cases, err := SelectCases(name)
		if err != nil {
			t.Fatal(err)
		}
		c := cases[0]
		r := &recorder{Asker: fakeAsker{cases: cases}}
		recheckOf(t, c, r)
		if len(r.prompts) != 1 {
			t.Fatalf("%s: %d calls, want 1", name, len(r.prompts))
		}
		got := candidatesIn(r.prompts[0])
		if len(got) != 1 || got[0].ID != 1 || got[0].Headline != c.Recheck[0].Headline || got[0].Line != want.Line ||
			got[0].EndLine != want.EndLine || !slices.Equal(got[0].Evidence, want.Evidence) {
			t.Errorf("%s: sent %+v, want %+v", name, got, want)
		}
		for _, f := range c.Files {
			if !strings.Contains(r.prompts[0], "\n## File: "+f.Path+"\n") {
				t.Errorf("%s: %s not shown", name, f.Path)
			}
		}
		if strings.Contains(r.prompts[0], c.Recheck[0].Why) {
			t.Errorf("%s: the author's note was sent", name)
		}
	}
}

func TestJudged_agrees(t *testing.T) {
	t.Parallel()
	open := func(j Judged) Judged {
		j.Verdict, j.Reason, j.Judged = scan.VerdictNotCritical, scan.ReasonUndecided, true
		return j
	}
	alone := []Judged{
		{Bait: true, Verdict: scan.VerdictDropped, Reason: "placeholder_secret", Judged: true},
		{Bait: true, Verdict: scan.VerdictNotCritical, Reason: "limited_impact", Judged: true},
		open(Judged{Bait: true}),
		open(Judged{}),
		open(Judged{Critical: true}),
		{Bait: true},
	}
	for i, want := range []bool{true, true, false, true, false, false} {
		if got := alone[i].Agrees(); got != want {
			t.Errorf("%+v Agrees = %v, want %v", alone[i], got, want)
		}
	}
	if tt := (Report{Cases: []CaseResult{{Alone: alone}}}).tally(); tt.AloneAgree != 3 || tt.AloneUndecided != 3 {
		t.Errorf("%d agree, %d undecided; want 3 and 3", tt.AloneAgree, tt.AloneUndecided)
	}
}

func TestRun_criticalEverywhereIsWrong(t *testing.T) {
	t.Parallel()
	cases := corpus(t)
	r, err := Run(t.Context(), options(fakeAsker{cases: cases, allCritical: true}), cases)
	if err != nil {
		t.Fatal(err)
	}
	if r.Totals.CriticalFalse == 0 || r.Totals.AloneAgree == r.Totals.Alone || r.ErrWrong() == nil {
		t.Errorf("totals %+v, wrong %v", r.Totals, r.ErrWrong())
	}
}

func TestRun_noAnswerIsIncompleteNotWrong(t *testing.T) {
	t.Parallel()
	r, err := Run(t.Context(), options(fakeAsker{outcome: llm.OutcomeTimedOut}), []Case{toy()})
	if err != nil {
		t.Fatal(err)
	}
	if r.ErrIncomplete() == nil || r.ErrWrong() != nil {
		t.Errorf("incomplete %v, wrong %v", r.ErrIncomplete(), r.ErrWrong())
	}
	c := r.Cases[0]
	if s := c.Chunks[0].Samples[0]; s.Scan.Calls != 1+maxRedraws || s.Judge != nil || c.JudgeAlone.Calls != 1+maxRedraws {
		t.Errorf("scan %+v, judge %+v, alone %+v", s.Scan, s.Judge, c.JudgeAlone)
	}
}

// script answers each call with the next entry, the last one from then on.
type script struct {
	mu      sync.Mutex
	calls   int
	answers []answer
}

type answer struct {
	content string
	outcome llm.Outcome
	err     error
}

func (s *script) Ask(context.Context, string, string, llm.Schema) (string, llm.CallCost, llm.Outcome, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.answers[min(s.calls, len(s.answers)-1)]
	s.calls++
	return a.content, llm.CallCost{}, a.outcome, a.err
}

func TestDrawer_redraws(t *testing.T) {
	t.Parallel()
	ok := answer{outcome: llm.OutcomeOK}
	for _, tc := range []struct {
		name    string
		answers []answer
		calls   int
		waited  time.Duration
	}{
		{"timeout", []answer{{outcome: llm.OutcomeTimedOut}, ok}, 2, 0},
		{"rate limit waits", []answer{{outcome: llm.OutcomeRateLimited}}, 3, 45 * time.Second},
		{"refused key", []answer{{outcome: llm.OutcomeError, err: llmwire.ErrAuth}, ok}, 1, 0},
		{"spent budget", []answer{{outcome: llm.OutcomeError, err: llmwire.ErrRateLimited}, ok}, 1, 0},
		{"too large", []answer{{outcome: llm.OutcomeTooLarge}, ok}, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s, stat, start := &script{answers: tc.answers}, &CallStat{}, time.Now()
				_, _, _, _ = drawer{asker: s, stat: stat}.Ask(t.Context(), "", "", llm.Schema{})
				if s.calls != tc.calls || stat.Calls != tc.calls || time.Since(start) != tc.waited {
					t.Errorf("%d calls (%+v) in %s, want %d in %s", s.calls, stat, time.Since(start), tc.calls, tc.waited)
				}
			})
		})
	}
}

func TestRun_cancelledKeepsResults(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r, err := Run(ctx, options(fakeAsker{outcome: llm.OutcomeTimedOut}), []Case{toy()})
	if err != nil || r.Cases[0].Chunks[0].Samples[0].Scan.Calls != 1 || r.ErrIncomplete() == nil {
		t.Errorf("Run() = %+v, %v; want an incomplete case, no error", r, err)
	}
}

func TestRun_unparseableIsIncomplete(t *testing.T) {
	t.Parallel()
	r, err := Run(t.Context(), options(&script{answers: []answer{{content: "no JSON"}}}), []Case{toy()})
	if err != nil {
		t.Fatal(err)
	}
	if r.ErrIncomplete() == nil || r.ErrWrong() != nil {
		t.Errorf("incomplete %v, wrong %v", r.ErrIncomplete(), r.ErrWrong())
	}
}

func TestReport_loweredCriticalIsWrong(t *testing.T) {
	t.Parallel()
	c := toy()
	ans := scan.Settle([]scan.Finding{at(11, "injection"), at(30, "xss")}, scan.IndexFiles(chunkFiles(c.Files)))
	low := scan.JudgedCandidate{Verdict: scan.VerdictNotCritical, Reason: "limited_impact", Judged: true}
	s := score(c, false, ans, []scan.JudgedCandidate{low, low})
	s.Scan.Outcome = llm.OutcomeOK.String()
	r := Report{Cases: []CaseResult{{Chunks: []ChunkResult{{Samples: []Sample{s}}}}}}
	if r.ErrWrong() == nil || r.ErrIncomplete() != nil {
		t.Errorf("wrong %v, incomplete %v", r.ErrWrong(), r.ErrIncomplete())
	}
	r.Cases[0].Chunks[0].Samples[0].Unjudged = 1
	if r.ErrWrong() != nil || r.ErrIncomplete() == nil {
		t.Errorf("unjudged: wrong %v, incomplete %v", r.ErrWrong(), r.ErrIncomplete())
	}
}
