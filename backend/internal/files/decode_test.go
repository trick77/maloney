package files

import (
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

func TestPlanHash(t *testing.T) {
	plan := func(paths ...string) *Plan {
		p := &Plan{}
		for _, path := range paths {
			p.Files = append(p.Files, File{Path: path})
		}
		return p
	}
	ab := plan("a.go", "b.go").Hash()
	if len(ab) != 64 || strings.Trim(ab, "0123456789abcdef") != "" {
		t.Errorf("hash %q is not hex SHA-256", ab)
	}
	if ab != plan("a.go", "b.go").Hash() {
		t.Error("same order, different hash")
	}
	for _, other := range []*Plan{plan("b.go", "a.go"), plan("a.gob.go"), plan("a.go"), plan("a.go", "b.go", "c.go"), plan()} {
		if other.Hash() == ab {
			t.Errorf("order %q hashes like [a.go b.go]", other.Paths())
		}
	}
}
