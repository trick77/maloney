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
	common := []string{"if err != nil {", "db.Exec(q)"}
	blank := func(n int) string { return strings.Repeat("\n", n) }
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
		// The common line stands at 100 and 518, the query at 520.
		"moved far, a common line left behind": {
			100, common, blank(99) + "if err != nil {\n" + blank(417) + "if err != nil {\n\ndb.Exec(q)\n", common, 518, 520,
		},
		"anchor at its nearest, the other nearest to it": {
			// x() twice: 20 is nearer to 15 than 5; y() at 1, 12, 23.
			15, []string{"y()", "x()"}, "y()\n" + blank(3) + "x()\n" + blank(6) + "y()\n" + blank(7) + "x()\n\n\ny()\n",
			[]string{"y()", "x()"}, 20, 23,
		},
		"all common, the nearer one anchors": {
			// x() at 1 and 9, y() at 4 and 12: from 5, y() at 4 is nearer.
			5, []string{"x()", "y()"}, "x()\n\n\ny()\n" + blank(4) + "x()\n\n\ny()\n", []string{"x()", "y()"}, 1, 4,
		},
		"all common, equally near, the first anchors": {
			// From 5, x() at 4 and y() at 6 tie: x() anchors, y() at 1 is nearer to it than 8.
			5, []string{"x()", "y()"}, "\ny()\n\nx()\n\ny()\n\n\nx()\n", []string{"x()", "y()"}, 2, 4,
		},
		"span capped at the anchor": {
			1, both, "q := r.Get()\n" + blank(MaxSpan+50) + "db.Exec(q)\n", both, 1, 1,
		},
		"span at the cap": {
			1, both, "q := r.Get()\n" + blank(MaxSpan-1) + "db.Exec(q)\n", both, 1, 1 + MaxSpan,
		},
		"span capped, the most lines with the anchor": {
			// The anchor b() stands at 202, a() at 1, c() and d() right behind b().
			202, []string{"a()", "b()", "c()", "d()"}, "a()\n" + blank(MaxSpan) + "b()\nc()\nd()\n",
			[]string{"a()", "b()", "c()", "d()"}, 202, 204,
		},
		"span capped, tie": {
			// The anchor b() at 151 reaches a() at 1 or c() at 301, not both.
			151, []string{"c()", "b()", "a()"}, "a()\n" + blank(149) + "b()\n" + blank(149) + "c()\n",
			[]string{"c()", "b()", "a()"}, 1, 151,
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
