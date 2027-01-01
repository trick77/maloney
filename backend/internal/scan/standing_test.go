package scan

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestStanding(t *testing.T) {
	const file = "func h() {\n\tq := r.Get()\n\n\tdb.Exec(q)\n}\n"
	both := []string{"q := r.Get()", "db.Exec(q)"}
	for name, tc := range map[string]struct {
		line     int
		evidence []string
		content  string
		want     []string // nil: does not stand
		from, to int
	}{
		"unchanged":           {2, both, file, both, 2, 4},
		"shifted down":        {2, both, "// a\n// b\n// c\n" + file, both, 5, 7},
		"first line removed":  {2, both, "func h() {\n\n\tdb.Exec(q)\n}\n", both[1:], 3, 3},
		"last line removed":   {2, both, "func h() {\n\tq := r.Get()\n}\n", both[:1], 2, 2},
		"re-spaced, CRLF":     {2, both, "func h() {\r\n  q  :=\tr.Get()\r\n    db.Exec(q)  \r\n}\r\n", both, 2, 3},
		"order swapped":       {2, both, "db.Exec(q)\nq := r.Get()", both, 1, 2},
		"duplicate, nearest":  {6, []string{"x()"}, "x()\n\n\n\nx()\n\n\n\nx()\n", []string{"x()"}, 5, 5},
		"duplicate, tie":      {3, []string{"x()"}, "x()\n\n\n\nx()\n", []string{"x()"}, 1, 1},
		"no line stands":      {2, both, "func h() {\n}\n", nil, 0, 0},
		"case differs":        {2, []string{"DB.Exec(q)"}, file, nil, 0, 0},
		"empty file":          {2, both, "", nil, 0, 0},
		"no evidence":         {2, nil, file, nil, 0, 0},
		"blank entry ignored": {2, []string{"", " \t", "db.Exec(q)"}, file, []string{"db.Exec(q)"}, 4, 4},
		"only blank entries":  {2, []string{"", " \n\t"}, file, nil, 0, 0},
		"wrapped line":        {2, []string{"db.Exec(a,\n  b)"}, "x()\n\tdb.Exec(a, b)\n", []string{"db.Exec(a,\n  b)"}, 2, 2},
		"wrapped line now two": {
			2, []string{"db.Exec(a,\n  b)", "x()"}, "x()\n\tdb.Exec(a,\n\t\tb)\n", []string{"x()"}, 1, 1,
		},
		"span capped": {
			1, both, "q := r.Get()\n" + strings.Repeat("\n", MaxSpan+50) + "db.Exec(q)\n", both, 1, 1 + MaxSpan,
		},
	} {
		t.Run(name, func(t *testing.T) {
			stored := func() Finding {
				return Finding{
					File: "a.go", Line: tc.line, EndLine: tc.line + 1, Category: "sql_injection",
					Headline: "h", Explanation: "e", Attack: "a",
					Evidence: slices.Clone(tc.evidence), Related: []string{"b.go"},
				}
			}
			f := stored()
			got, ok := Standing(f, tc.content)

			var want Finding
			if tc.want != nil {
				want = stored()
				want.Evidence, want.Line, want.EndLine = tc.want, tc.from, tc.to
			}
			if ok != (tc.want != nil) || !reflect.DeepEqual(got, want) {
				t.Errorf("got %+v, %v\nwant %+v", got, ok, want)
			}

			// What stands is hashed as both the stored finding and the file are.
			stands, was := LineHashes(tc.content), EvidenceHashes(f)
			if shared := slices.ContainsFunc(was, func(h string) bool { return stands[h] }); ok != shared {
				t.Errorf("ok = %v, shares a hash with the file = %v", ok, shared)
			}
			for _, h := range EvidenceHashes(got) {
				if !stands[h] || !slices.Contains(was, h) {
					t.Errorf("hash %s is not both the stored finding's and the file's", h)
				}
			}

			// The result shares no slice with the stored finding.
			for i := range got.Evidence {
				got.Evidence[i] = "changed"
			}
			for i := range got.Related {
				got.Related[i] = "changed"
			}
			if !reflect.DeepEqual(f, stored()) {
				t.Errorf("input mutated: %+v", f)
			}
		})
	}
}
