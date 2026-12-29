package scan

import (
	"slices"
	"testing"

	"github.com/trick77/maloney/internal/chunk"
)

func TestEvidenceHashes(t *testing.T) {
	a := EvidenceHashes(Finding{Evidence: []string{"db.Exec(x)", "  q :=   r.Get()\t", "", "db.Exec(x)"}})
	b := EvidenceHashes(Finding{Evidence: []string{"q := r.Get()", "\tdb.Exec(x) "}})
	if len(a) != 2 || !slices.Equal(a, b) || !slices.IsSorted(a) || len(a[0]) != 64 {
		t.Errorf("a = %v, b = %v: whitespace, order and duplicates must not matter", a, b)
	}
	if slices.Equal(EvidenceHashes(Finding{Evidence: []string{"DB.Exec(x)"}}), EvidenceHashes(Finding{Evidence: []string{"db.Exec(x)"}})) {
		t.Error("case is kept")
	}
	if got := EvidenceHashes(Finding{}); got == nil || len(got) != 0 {
		t.Errorf("no evidence: %#v, want an empty list", got)
	}
}

// A file's lines hash as the evidence quoting them does, whatever the
// indentation and line ending; its blank lines are none.
func TestLineHashes(t *testing.T) {
	got := LineHashes("func f() {\r\n\r\n\tq :=   r.Get()\r\n}\r\n")
	if len(got) != 3 {
		t.Errorf("hashes = %d, want 3: the blank line is none", len(got))
	}
	for _, h := range EvidenceHashes(Finding{Evidence: []string{"q := r.Get()", "func f() {"}}) {
		if !got[h] {
			t.Errorf("a quoted line's hash %s is not among the file's", h)
		}
	}
	if got[EvidenceHashes(Finding{Evidence: []string{"q := r.Post()"}})[0]] {
		t.Error("a line the file does not hold is among its hashes")
	}
}

func TestOverlaps(t *testing.T) {
	h := func(lines ...string) []string { return EvidenceHashes(Finding{Evidence: lines}) }
	if !Overlaps("a.go", h("x()", "y()"), "a.go", h("y()", "z()")) {
		t.Error("one shared line overlaps")
	}
	if !Overlaps("a.go", h("  x( )"), "a.go", h("x( )")) {
		t.Error("whitespace-only differences overlap")
	}
	if Overlaps("a.go", h("x()"), "b.go", h("x()")) {
		t.Error("different files never overlap")
	}
	if Overlaps("a.go", h("x()"), "a.go", h("z()")) || Overlaps("a.go", nil, "a.go", nil) {
		t.Error("no shared line, no overlap")
	}
}

// The baseline eval's case: one IDOR reported twice in one answer, as
// auth_bypass and as data_exposure. One kept, one repeat of it.
func TestSettleCollapsesTheTwoCategoryIDOR(t *testing.T) {
	files := []chunk.File{{Path: "api/orders.go", Content: "func Get(w http.ResponseWriter, r *http.Request) {\n" + // 1
		"\tid := r.PathValue(\"id\")\n" + // 2
		"\torder := db.Order(id)\n" + // 3
		"\tjson.NewEncoder(w).Encode(order)\n" + // 4
		"}\n"}} // 5
	idor := func(category string, line int, evidence ...string) Finding {
		return Finding{File: "api/orders.go", Line: line, EndLine: line, Category: category,
			Headline: "Any order by id", Explanation: "no owner check", Attack: "GET /orders/2", Evidence: evidence}
	}
	got := Settle([]Finding{
		idor("auth_bypass", 3, "order := db.Order(id)", "id := r.PathValue(\"id\")"),
		idor("data_exposure", 4, "  json.NewEncoder(w).Encode(order)", "order :=  db.Order(id)"),
		idor("injection", 4, "os.Exit(1)"),
	}, IndexFiles(files))
	if len(got.Kept) != 1 || got.Kept[0].Category != "auth_bypass" {
		t.Fatalf("kept = %+v, want the first only", got.Kept)
	}
	if len(got.Repeats) != 1 || got.Repeats[0].Of != 0 || got.Repeats[0].Finding.Category != "data_exposure" {
		t.Fatalf("repeats = %+v", got.Repeats)
	}
	if len(got.Dropped) != 1 || got.Dropped[0].Reason != DropEvidenceNotFound {
		t.Fatalf("dropped = %+v", got.Dropped)
	}
}

// Only kept findings are compared against: C overlaps B, a repeat, not A.
func TestDedupeAgainstKeptOnly(t *testing.T) {
	f := func(file string, ev ...string) Finding { return Finding{File: file, Evidence: ev} }
	kept, repeats := Dedupe([]Finding{
		f("a.go", "h1"),
		f("a.go", "h1", "h2"),
		f("a.go", "h2"),
		f("b.go", "h1"),
		f("a.go", "h3", "h2"),
	})
	if len(kept) != 3 || kept[1].Evidence[0] != "h2" || kept[2].File != "b.go" {
		t.Errorf("kept = %+v", kept)
	}
	if len(repeats) != 2 || repeats[0].Of != 0 || repeats[1].Of != 1 {
		t.Errorf("repeats = %+v", repeats)
	}
}

func TestMatchKnown(t *testing.T) {
	h := func(lines ...string) []string { return EvidenceHashes(Finding{Evidence: lines}) }
	known := []Known{
		{ID: 7, File: "a.go", Hashes: h("x()")},
		{ID: 9, File: "b.go", Hashes: h("x()")},
		{ID: 3, File: "a.go", Hashes: h("y()", "x()")},
	}
	got := MatchKnown([]Finding{
		{File: "a.go", Evidence: []string{" x() "}},
		{File: "a.go", Evidence: []string{"z()"}},
		{File: "b.go", Evidence: []string{"x()", "y()"}},
	}, known)
	if len(got) != 3 || !slices.Equal(got[0], []int64{7, 3}) || got[1] != nil || !slices.Equal(got[2], []int64{9}) {
		t.Errorf("got %v", got)
	}
}
