package evals

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
)

// fixAsker reports found in of and again in any other version of it, rates
// every candidate critical and answers the fix call with fix. An outcome that
// is not OK is that call's.
type fixAsker struct {
	of                       Case
	found, again             []scan.Finding
	fix                      string
	fixOutcome, againOutcome llm.Outcome
}

func (a fixAsker) Ask(_ context.Context, _, user string, schema llm.Schema) (string, llm.CallCost, llm.Outcome, error) {
	type obj = map[string]any
	nano := int64(1000)
	answer := func(v any) (string, llm.CallCost, llm.Outcome, error) {
		blob, err := json.Marshal(v)
		return string(blob), llm.CallCost{Answered: true, NanoUSD: &nano}, llm.OutcomeOK, err
	}
	none := func(o llm.Outcome) (string, llm.CallCost, llm.Outcome, error) {
		return "", llm.CallCost{}, o, errors.New("no answer")
	}
	switch schema.Name {
	case scan.SchemaName:
		report := a.found
		if !strings.Contains(user, chunk.Render(chunkFiles(a.of.Files))) {
			if a.againOutcome != llm.OutcomeOK {
				return none(a.againOutcome)
			}
			report = a.again
		}
		findings := []obj{}
		for _, f := range report {
			findings = append(findings, obj{"file": f.File, "line": f.Line, "end_line": f.EndLine, "category": f.Category,
				"headline": f.Headline, "explanation": "e", "attack": "a", "evidence": f.Evidence, "related": []string{}})
		}
		return answer(obj{"findings": findings})
	case scan.FixSchemaName:
		if a.fixOutcome != llm.OutcomeOK {
			return none(a.fixOutcome)
		}
		return a.fix, llm.CallCost{Answered: true, NanoUSD: &nano}, llm.OutcomeOK, nil
	}
	verdicts := []obj{}
	for line := range strings.SplitSeq(user, "\n") {
		var cd struct {
			ID       int      `json:"id"`
			Evidence []string `json:"evidence"`
		}
		if json.Unmarshal([]byte(line), &cd) == nil && cd.ID > 0 {
			verdicts = append(verdicts, obj{"id": cd.ID, "verdict": scan.VerdictCritical, "reason": "critical", "proof": cd.Evidence})
		}
	}
	return answer(obj{"verdicts": verdicts, "needs": []obj{}})
}

// patch is a fix answer.
func patch(line, endLine int, replacement string) string {
	blob, _ := json.Marshal(map[string]any{"line": line, "end_line": endLine, "replacement": replacement, "hint": "the hint"})
	return string(blob)
}

// critToy is toy with its critical entry alone.
func critToy() Case {
	c := toy()
	c.Expected = c.Expected[:1]
	return c
}

func TestRun_fixes(t *testing.T) {
	t.Parallel()
	yes, no := true, false
	crit := []scan.Finding{at(11, "injection")}
	// Twenty lines more above the entry: its line 11 is line 31 then.
	longer := patch(2, 2, strings.TrimSuffix(strings.Repeat("added\n", 21), "\n"))
	moved := at(31, "injection")
	moved.Evidence = []string{"line 11"}
	inside := at(22, "injection")
	inside.Evidence = []string{"line 11"}
	for _, tc := range []struct {
		name   string
		asker  fixAsker
		want   FixOutcome
		totals Totals
		calls  int // fix calls and rescans
	}{
		{"the flaw is gone", fixAsker{found: crit, fix: patch(10, 12, "safe()")},
			FixOutcome{Entry: "crit", Status: scan.FixProposed, StillCaught: &no},
			Totals{FixAsked: 1, FixProposed: 1, FixChecked: 1}, 2},
		{"caught again, further down", fixAsker{found: crit, fix: longer, again: []scan.Finding{moved}},
			FixOutcome{Entry: "crit", Status: scan.FixProposed, StillCaught: &yes},
			Totals{FixAsked: 1, FixProposed: 1, FixChecked: 1, FixStillCaught: 1}, 2},
		{"caught again, inside a longer replacement", fixAsker{found: crit, fix: patch(10, 12, strings.Repeat("added\n", 12)+"line 11\nadded\nadded"),
			again: []scan.Finding{inside}},
			FixOutcome{Entry: "crit", Status: scan.FixProposed, StillCaught: &yes},
			Totals{FixAsked: 1, FixProposed: 1, FixChecked: 1, FixStillCaught: 1}, 2},
		{"another category at its place", fixAsker{found: crit, fix: patch(1, 1, "safe()"), again: []scan.Finding{at(11, "xss")}},
			FixOutcome{Entry: "crit", Status: scan.FixProposed, StillCaught: &no},
			Totals{FixAsked: 1, FixProposed: 1, FixChecked: 1}, 2},
		{"the second scan gives no answer", fixAsker{found: crit, fix: patch(10, 12, "safe()"), againOutcome: llm.OutcomeTimedOut},
			FixOutcome{Entry: "crit", Status: scan.FixProposed}, Totals{FixAsked: 1, FixProposed: 1}, 2 + maxRedraws},
		{"a critical extra", fixAsker{found: []scan.Finding{at(25, "ssrf")}, fix: patch(25, 25, "safe()")},
			FixOutcome{Status: scan.FixProposed}, Totals{FixAsked: 1, FixProposed: 1}, 1},
		{"no replacement", fixAsker{found: crit, fix: noPatch},
			FixOutcome{Entry: "crit", Status: scan.FixHintOnly, Reason: scan.FixNoReplacement}, Totals{FixAsked: 1}, 1},
		{"nothing at all", fixAsker{found: crit, fix: `{"line": 0, "end_line": 0, "replacement": "", "hint": ""}`},
			FixOutcome{Entry: "crit", Status: scan.FixNone}, Totals{FixAsked: 1}, 1},
		{"refused", fixAsker{found: crit, fix: patch(39, 41, "safe()")},
			FixOutcome{Entry: "crit", Status: scan.FixHintOnly, Reason: scan.FixRangeInvalid},
			Totals{FixAsked: 1, FixRejected: 1, FixReasons: map[string]int{scan.FixRangeInvalid: 1}}, 1},
		{"refused, without a hint", fixAsker{found: crit, fix: `{"line": 11, "end_line": 11, "replacement": "line 11", "hint": ""}`},
			FixOutcome{Entry: "crit", Status: scan.FixNone, Reason: scan.FixNoop},
			Totals{FixAsked: 1, FixRejected: 1, FixReasons: map[string]int{scan.FixNoop: 1}}, 1},
		{"no answer", fixAsker{found: crit, fixOutcome: llm.OutcomeTimedOut},
			FixOutcome{Entry: "crit", Status: scan.FixFailed, Reason: "timed_out"}, Totals{FixAsked: 1}, 1 + maxRedraws},
		{"unparseable", fixAsker{found: crit, fix: "no JSON"},
			FixOutcome{Entry: "crit", Status: scan.FixFailed, Reason: "unparseable"}, Totals{FixAsked: 1}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, before := critToy(), critToy()
			// Its first line alone: the rest of the range is the patch's to move.
			c.Expected[0].Lines[1], before.Expected[0].Lines[1] = 10, 10
			tc.asker.of = critToy()
			r, err := Run(t.Context(), options(tc.asker), []Case{c})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(c, before) {
				t.Errorf("the run changed the case: %+v", c)
			}
			s := r.Cases[0].Chunks[0].Samples[0]
			tc.want.File, tc.want.Line = "a.go", tc.asker.found[0].Line
			if len(s.Fixes) != 1 || !reflect.DeepEqual(s.Fixes[0], tc.want) {
				t.Errorf("fixes %+v, want %+v", s.Fixes, tc.want)
			}
			got := r.Totals
			if got.FixAsked != tc.totals.FixAsked || got.FixProposed != tc.totals.FixProposed || got.FixRejected != tc.totals.FixRejected ||
				got.FixChecked != tc.totals.FixChecked || got.FixStillCaught != tc.totals.FixStillCaught || !maps.Equal(got.FixReasons, tc.totals.FixReasons) {
				t.Errorf("totals %+v, want %+v", got, tc.totals)
			}
			var spent CallStat
			spent.add(s.Fix)
			spent.add(s.Rescan)
			// Beside them the scan, its judge and the judge alone.
			if spent.Calls != tc.calls || r.Spent().Calls != tc.calls+3 {
				t.Errorf("%d calls of %d in all, want %d", spent.Calls, r.Spent().Calls, tc.calls)
			}
			if tc.want.Entry != "" && errors.Join(r.ErrWrong(), r.ErrIncomplete()) != nil {
				t.Errorf("a fix call is held against the run: %v, %v", r.ErrWrong(), r.ErrIncomplete())
			}
			if !r.FixMeasured || !r.Complete() {
				t.Errorf("measured %v, complete %v", r.FixMeasured, r.Complete())
			}
			blob, err := r.JSON()
			if err != nil {
				t.Fatal(err)
			}
			for _, not := range []string{"safe()", "added", "the hint"} {
				if strings.Contains(string(blob), not) {
					t.Errorf("the result holds the model's %q", not)
				}
			}
			d := NewDir(t.TempDir())
			r.Model, r.Effort = "m", "high"
			if _, err := d.Write(r, day(t, "2027-01-02")); err != nil {
				t.Fatal(err)
			}
			if local, unreadable, _ := recorded(t, d); len(local) != 1 || len(unreadable) != 0 {
				t.Errorf("stored %v, unreadable %v", local, unreadable)
			}
		})
	}
}

// A real case's entry outside the scan's categories is located, never caught:
// the scan of the patched case is asked for the one as for the other. A finding
// at a twin's patched place gets its fix call too, but there is no entry to
// look for again.
func TestRun_fixesReal(t *testing.T) {
	t.Parallel()
	byName := realCases(t)
	// A line above every place: nothing moves and the flaw stands.
	harmless := patch(1, 1, "patched()")
	for _, tc := range []struct {
		name, file, line string
		at               int
		entry            string
	}{
		{"profile-update", "", "", 12, "profile-mass-assignment"},
		{"customer-search-fixed", "", "", 12, ""},
	} {
		c := byName[tc.name]
		f := scan.Finding{File: c.Files[0].Path, Line: tc.at, EndLine: tc.at, Category: "injection", Headline: "h",
			Evidence: []string{c.Files[0].Lines()[tc.at-1]}}
		r, err := Run(t.Context(), options(fixAsker{of: c, found: []scan.Finding{f}, again: []scan.Finding{f}, fix: harmless}), []Case{c})
		if err != nil {
			t.Fatal(err)
		}
		fixes := r.Cases[0].Chunks[0].Samples[0].Fixes
		if len(fixes) != 1 || fixes[0].Status != scan.FixProposed || fixes[0].Entry != tc.entry {
			t.Errorf("%s: fixes %+v", tc.name, fixes)
			continue
		}
		if again := fixes[0].StillCaught; (again != nil) != (tc.entry != "") || again != nil && !*again {
			t.Errorf("%s: still caught %v", tc.name, again)
		}
	}
}

// Its totals have to be those of its answers, as for every other count.
func TestStoredRun_fixTotals(t *testing.T) {
	t.Parallel()
	a := fixAsker{of: critToy(), found: []scan.Finding{at(11, "injection")}, fix: patch(10, 12, "safe()")}
	r, err := Run(t.Context(), options(a), []Case{critToy()})
	if err != nil {
		t.Fatal(err)
	}
	r.Model, r.Effort = "m", "high"
	if err := (StoredRun{Report: r}).consistent(); err != nil {
		t.Fatal(err)
	}
	r.Totals.FixStillCaught++
	if (StoredRun{Report: r}).consistent() == nil {
		t.Error("accepted with one more still caught than its answers have")
	}
}

func TestRun_noFixForSecret(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		category, line string
		calls          int
	}{
		{scan.CategoryHardcodedSecret, "line 11", 0},
		{"injection", `password = "hunter2pass"`, 0},
		// Masked, but no secret.
		{"injection", "new ObjectInputStream(new ByteArrayInputStream(data))", 1},
	} {
		c := critToy()
		c.Files[0].Content = strings.Replace(c.Files[0].Content, "line 11\n", tc.line+"\n", 1)
		c.Expected[0].Category = tc.category
		f := at(11, tc.category)
		f.Evidence = []string{tc.line}
		asked := &recorder{Asker: fixAsker{of: c, found: []scan.Finding{f}, fix: patch(11, 11, "safe()")}}
		r, err := Run(t.Context(), options(asked), []Case{c})
		if err != nil {
			t.Fatal(err)
		}
		s := r.Cases[0].Chunks[0].Samples[0]
		if len(s.CriticalCaught) != 1 || len(asked.fixes) != tc.calls || len(s.Fixes) != tc.calls || (s.Fix != nil) != (tc.calls > 0) || !r.FixMeasured {
			t.Errorf("%s, %s: %d fix calls, want %d; sample %+v", tc.category, tc.line, len(asked.fixes), tc.calls, s)
		}
	}
}

// The file may take a tenth of the chunk size: less than all of it is shown
// around the finding, and no call is made when its own line does not fit.
func TestRun_fixBudget(t *testing.T) {
	t.Parallel()
	long := "line 11 " + strings.Repeat("x ", 300)
	for _, tc := range []struct {
		name    string
		line    string
		outcome string
		calls   int
	}{{"cut", "line 11", scan.FixHintOnly, 1}, {"its own line too long", long, scan.FixSkipped, 0}} {
		c := critToy()
		c.Files[0].Content = strings.Replace(c.Files[0].Content, "line 11\n", tc.line+"\n", 1)
		f := at(11, "injection")
		f.Evidence = []string{tc.line}
		asked := &recorder{Asker: fixAsker{of: c, found: []scan.Finding{f}, fix: noPatch}}
		opt := options(asked)
		opt.Budget = 1000
		r, err := Run(t.Context(), opt, []Case{c})
		if err != nil {
			t.Fatal(err)
		}
		s := r.Cases[0].Chunks[0].Samples[0]
		if len(s.Fixes) != 1 || s.Fixes[0].Status != tc.outcome || len(asked.fixes) != tc.calls || r.Totals.FixAsked != tc.calls {
			t.Errorf("%s: %d calls, %+v", tc.name, len(asked.fixes), s.Fixes)
		}
		for _, p := range asked.fixes {
			if !strings.Contains(p, "line 11") || strings.Contains(p, "line 40") {
				t.Errorf("%s: shown is not the finding's part of the file: %s", tc.name, p)
			}
		}
	}
}

// The patched case is scanned by its own files and with its notes, in a padded
// run too; a finding in the filler gets no fix.
func TestRun_fixPadded(t *testing.T) {
	t.Parallel()
	c := critToy()
	c.Context = "Only the batch network."
	filler := scan.Finding{File: padPrefix + "pkg/f000.go", Line: 4, EndLine: 4, Category: "injection", Headline: "filler",
		Evidence: []string{"return decorate000(in, 0)"}}
	asked := &recorder{Asker: fixAsker{of: c, found: []scan.Finding{at(11, "injection"), filler}, fix: patch(10, 12, "safe()")}}
	opt := options(asked)
	opt.Pad = loadPad(t, checkout(t, 400), padTokens)
	r, err := Run(t.Context(), opt, []Case{c})
	if err != nil {
		t.Fatal(err)
	}
	if tt := r.Totals; tt.FixAsked != 3 || tt.FixProposed != 3 || tt.FixChecked != 3 || tt.FixStillCaught != 0 || len(asked.fixes) != 3 {
		t.Errorf("totals %+v, %d fix calls", tt, len(asked.fixes))
	}
	scans := 0
	for _, p := range asked.prompts {
		if !strings.Contains(p, "safe()") {
			continue
		}
		scans++
		if strings.Contains(p, padPrefix+"pkg/") || !strings.Contains(p, "\n> Only the batch network.\n") || strings.Contains(p, "line 11\n") {
			t.Errorf("the patched case is scanned with filler, without its notes or unpatched")
		}
	}
	if scans != 3 {
		t.Errorf("%d scans of the patched case, want 3", scans)
	}
}

func TestMovedLines(t *testing.T) {
	t.Parallel()
	longer := scan.Fix{Line: 10, EndLine: 12, Replacement: "a\nb\nc\nd\ne"}
	shorter := scan.Fix{Line: 10, EndLine: 12, Replacement: "a"}
	for _, tc := range []struct {
		lines           [2]int
		longer, shorter [2]int
	}{
		{[2]int{1, 9}, [2]int{1, 9}, [2]int{1, 9}},
		{[2]int{13, 14}, [2]int{15, 16}, [2]int{11, 12}},
		{[2]int{10, 12}, [2]int{10, 14}, [2]int{10, 10}},
		{[2]int{8, 20}, [2]int{8, 22}, [2]int{8, 18}},
		{[2]int{9, 11}, [2]int{9, 14}, [2]int{9, 10}},
		{[2]int{10, 10}, [2]int{10, 14}, [2]int{10, 10}},
		{[2]int{12, 12}, [2]int{10, 14}, [2]int{10, 10}},
		{[2]int{12, 20}, [2]int{10, 22}, [2]int{10, 18}},
	} {
		if got := movedLines(tc.lines, longer); got != tc.longer {
			t.Errorf("%v, longer: %v, want %v", tc.lines, got, tc.longer)
		}
		if got := movedLines(tc.lines, shorter); got != tc.shorter {
			t.Errorf("%v, shorter: %v, want %v", tc.lines, got, tc.shorter)
		}
	}
}

// An entry's other places move in the patched file alone, and in the copy
// alone.
func TestWithFix_also(t *testing.T) {
	t.Parallel()
	build := func() Case {
		c := critToy()
		c.Files = append(c.Files, File{Path: "b.go", Content: c.Files[0].Content})
		c.Expected[0].Also = []Anchor{{File: "b.go", Lines: [2]int{20, 22}}, {File: "a.go", Lines: [2]int{30, 30}}}
		return c
	}
	c := build()
	got := withFix(c, 0, scan.Fix{Status: scan.FixProposed, Line: 1, EndLine: 1, Replacement: "x\ny\nz"})
	e := got.Expected[0]
	if e.Lines != [2]int{12, 14} || e.Also[0].Lines != [2]int{20, 22} || e.Also[1].Lines != [2]int{32, 32} ||
		!strings.HasPrefix(got.Files[0].Content, "x\ny\nz\nline 2\n") || got.Files[1] != c.Files[1] {
		t.Errorf("got %+v", got)
	}
	if !reflect.DeepEqual(c, build()) {
		t.Errorf("the case itself changed: %+v", c)
	}
}

func TestReport_writesFixes(t *testing.T) {
	t.Parallel()
	yes, no := true, false
	fixes := []FixOutcome{
		{File: "a.go", Line: 1, Entry: "x", Status: scan.FixProposed, StillCaught: &yes},
		{File: "a.go", Line: 2, Entry: "y", Status: scan.FixProposed, StillCaught: &no},
		{File: "a.go", Line: 3, Status: scan.FixHintOnly, Reason: scan.FixTooLong},
		{File: "a.go", Line: 4, Status: scan.FixNone, Reason: scan.FixTooLong},
		{File: "a.go", Line: 5, Status: scan.FixSkipped, Reason: "too_large"},
	}
	r := Report{FixMeasured: true, Samples: 1, Cases: []CaseResult{{Case: "c", Chunks: []ChunkResult{{Samples: []Sample{{Fixes: fixes}}}}}}}
	r.Totals = r.tally()
	written := func() string {
		var out strings.Builder
		r.Write(&out)
		return out.String()
	}
	for _, want := range []string{"2 of 4 (50%) proposed, 2 of 4 (50%) rejected by validation; seeded flaw still caught after the patch: 1 of 2 (50%)\n",
		"fix rejected by validation: too_long 2\n", "still caught after the patch c: x at a.go:1\n", "no fix c: a.go:5 skipped (too_large)\n"} {
		if out := written(); !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	r.Cases[0].Chunks[0].Samples[0].Fixes, r.FixMeasured = nil, false
	r.Totals = r.tally()
	if out := written(); strings.Contains(out, "proposed") {
		t.Errorf("a run without fix calls: %s", out)
	}
}

// The calls of a step are independent: one that failed stays named.
func TestCallStat_with(t *testing.T) {
	t.Parallel()
	var sum *CallStat
	for i, outcome := range []llm.Outcome{llm.OutcomeOK, llm.OutcomeTimedOut, llm.OutcomeOK} {
		one := CallStat{Calls: 1, NanoUSD: 2}
		one.end(outcome, nil)
		sum = sum.with(one)
		if want := fmt.Sprint(i > 0); fmt.Sprint(sum.incomplete()) != want || sum.Calls != i+1 || sum.NanoUSD != int64(2*(i+1)) {
			t.Errorf("after call %d: %+v", i+1, sum)
		}
	}
}
