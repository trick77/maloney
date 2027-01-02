package files

import (
	"slices"
	"strings"
	"testing"
)

func TestDecode(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
		ok   bool
	}{
		{"utf-8 as is", "Grüezi\nMüller\n", "Grüezi\nMüller\n", true},
		{"bom stripped", "\xef\xbb\xbfkey=value\n", "key=value\n", true},
		{"bom only at the start", "a\xef\xbb\xbf", "a" + string(rune(0xfeff)), true},
		{"iso-8859-1", "name=M\xfcller\r\nort=Z\xfcrich \xa9\n", "name=Müller\r\nort=Zürich ©\n", true},
		{"iso-8859-1 high bytes", "\x80\xff", "\u0080ÿ", true},
		{"empty", "", "", true},
		{"nul in utf-8", "x = 1\x00", "", false},
		{"nul in iso-8859-1", "\xfc\x00", "", false},
		{"nul past the first 8000 bytes", strings.Repeat("a", 9000) + "\x00", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := Decode([]byte(tt.in))
			if got != tt.want || ok != tt.ok {
				t.Errorf("Decode(%q) = %q, %v; want %q, %v", tt.in, got, ok, tt.want, tt.ok)
			}
		})
	}
}

// An ISO-8859-1 file is ordered like any other, on its decoded text: its
// entry-point signal is found and its lines keep their count.
func TestOrderDecodesISO88591(t *testing.T) {
	src := &fakeSource{files: map[string]string{
		"src/main/java/a/Api.java": "package a;\n// Gr\xfc\xdfe\n@RestController\nclass Api {}\n",
		"src/main/java/a/B.java":   "package a;\nclass B {}\n",
	}}
	plan, err := Order(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	f, ok := plan.File("src/main/java/a/Api.java")
	if !ok || !f.EntryPoint || len(plan.Skipped) != 0 {
		t.Errorf("file %+v %v, skipped %v", f, ok, plan.Skipped)
	}
}

func TestHashPaths(t *testing.T) {
	ab := HashPaths([]string{"a.go", "b.go"})
	if len(ab) != 64 || strings.Trim(ab, "0123456789abcdef") != "" {
		t.Errorf("hash %q is not hex SHA-256", ab)
	}
	if ab != HashPaths([]string{"a.go", "b.go"}) {
		t.Error("same order, different hash")
	}
	for _, other := range [][]string{{"b.go", "a.go"}, {"a.gob.go"}, {"a.go"}, {"a.go", "b.go", "c.go"}, nil} {
		if HashPaths(other) == ab {
			t.Errorf("order %q hashes like [a.go b.go]", other)
		}
	}
}

func allBut(p *Plan, not string) map[string]bool {
	may := map[string]bool{}
	for _, f := range p.Files {
		may[f.Path] = f.Path != not
	}
	return may
}

// Direct imports only, the first of each file up to the limit, an entry point
// after the others. One that may not be read takes no other's place.
func TestImportsOf(t *testing.T) {
	fs := []File{
		{Path: "a.go", Imports: []string{"b.go", "lib.go", "util.go"}},
		{Path: "b.go", EntryPoint: true, Imports: []string{"lib.go"}},
		{Path: "lib.go", Imports: []string{"deep.go"}},
		{Path: "util.go"},
		{Path: "deep.go"},
	}
	plan := &Plan{Files: fs, at: map[string]int{}}
	for i, f := range fs {
		plan.at[f.Path] = i
		fs[i].ranked = f.Imports
	}
	for _, tc := range []struct {
		paths []string
		limit int
		not   string
		want  []string
	}{
		{[]string{"a.go"}, 8, "", []string{"lib.go", "util.go", "b.go"}},
		{[]string{"a.go"}, 2, "", []string{"lib.go", "util.go"}},
		{[]string{"a.go"}, 2, "lib.go", []string{"util.go", "b.go"}},
		{[]string{"a.go", "b.go"}, 1, "", []string{"lib.go", "lib.go"}},
		{[]string{"util.go", "gone.go"}, 8, "", nil},
	} {
		if got := plan.ImportsOf(tc.paths, tc.limit, allBut(plan, tc.not)); !slices.Equal(got, tc.want) {
			t.Errorf("imports of %q, at most %d = %q, want %q", tc.paths, tc.limit, got, tc.want)
		}
	}
}

// Direct importers only, in the order of the files, the first of each
// changed file up to the limit; a file importing two of them comes once.
func TestImporters(t *testing.T) {
	plan := &Plan{Files: []File{
		{Path: "z.go", Imports: []string{"lib.go"}},
		{Path: "a.go", Imports: []string{"lib.go", "util.go"}},
		{Path: "b.go", Imports: []string{"a.go"}},
		{Path: "c.go", Imports: []string{"lib.go"}},
		{Path: "lib.go"},
		{Path: "util.go"},
	}}
	for _, tc := range []struct {
		changed []string
		limit   int
		not     string
		want    []string
	}{
		{[]string{"lib.go"}, 8, "", []string{"z.go", "a.go", "c.go"}},
		{[]string{"lib.go"}, 2, "", []string{"z.go", "a.go"}},
		{[]string{"lib.go"}, 2, "z.go", []string{"a.go", "c.go"}},
		{[]string{"util.go", "lib.go"}, 1, "", []string{"z.go", "a.go"}},
		{[]string{"util.go", "lib.go", "a.go"}, 8, "", []string{"z.go", "a.go", "b.go", "c.go"}},
		{[]string{"b.go", "gone.go"}, 8, "", nil},
		{nil, 8, "", nil},
	} {
		if got := plan.Importers(tc.changed, tc.limit, allBut(plan, tc.not)); !slices.Equal(got, tc.want) {
			t.Errorf("importers of %q, at most %d = %q, want %q", tc.changed, tc.limit, got, tc.want)
		}
	}
}
