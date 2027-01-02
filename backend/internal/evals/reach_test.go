package evals

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestReachOf(t *testing.T) {
	filler := strings.Repeat("x = 1\n", 30)
	repo := source{
		{Path: "a/one.py", Content: filler},
		{Path: "b/two.py", Content: filler},
		{Path: "web/routes.py", Content: "from svc.pay import pay\n\n@router.get(\"/p\")\ndef get(): return pay()\n"},
		{Path: "svc/pay.py", Content: "def pay(): pass\n"},
		{Path: "z/late.py", Content: filler + "last = 1\n"},
	}
	bytes := func(s string) int { return len(s) }
	for name, tc := range map[string]struct {
		file    string
		line    int
		related []string
		chunks  int
		want    Reach
	}{
		"with its caller":      {"svc/pay.py", 1, []string{"web/routes.py"}, 1, Reach{Place: 2, Listed: 5, Chunk: 1, Related: 1}},
		"far from its caller":  {"z/late.py", 1, []string{"web/routes.py"}, 10, Reach{Place: 5, Listed: 5, Chunk: 4, Related: 1, Apart: []string{"web/routes.py"}}},
		"behind the limit":     {"z/late.py", 1, []string{"web/routes.py"}, 1, Reach{Place: 5, Listed: 5, Related: 1, Apart: []string{"web/routes.py"}}},
		"a file never scanned": {"gone.py", 1, nil, 10, Reach{Listed: 5}},
	} {
		t.Run(name, func(t *testing.T) {
			e := Expectation{File: tc.file, Lines: [2]int{tc.line, tc.line}, Related: tc.related}
			got, err := ReachOf(t.Context(), repo, e, bytes, 500, tc.chunks) // one filler file each
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got.Apart, tc.want.Apart) || fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
			if got.Together() != (tc.want.Chunk > 0 && tc.want.Apart == nil) {
				t.Errorf("Together = %v for %+v", got.Together(), got)
			}
		})
	}
}

// A run cut short has no measurement: what it had read so far would pass for a
// flaw the scan never shows.
func TestReachOf_cancelled(t *testing.T) {
	repo := source{{Path: "a.py", Content: "x = 1\n"}, {Path: "b.py", Content: "y = 1\n"}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	count := func(s string) int { // first asked while the chunk is built
		cancel()
		return len(s)
	}
	got, err := ReachOf(ctx, repo, Expectation{File: "b.py", Lines: [2]int{1, 1}}, count, 1000, 1)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("got %+v, %v", got, err)
	}
}

// A file cut into windows is reached where its line is shown, not where the
// file starts, and read on past the limit.
func TestReachOf_window(t *testing.T) {
	var b strings.Builder
	for i := range 400 {
		fmt.Fprintf(&b, "v%d = 1\n", i)
	}
	repo := source{{Path: "big.py", Content: b.String()}}
	at := func(line int) int {
		got, err := ReachOf(t.Context(), repo, Expectation{File: "big.py", Lines: [2]int{line, line}},
			func(s string) int { return len(s) }, 1500, 1)
		if err != nil {
			t.Fatal(err)
		}
		return got.Chunk
	}
	if first, last := at(1), at(400); first != 1 || last < 2 {
		t.Errorf("line 1 in chunk %d, line 400 in chunk %d", first, last)
	}
}
