package evals

import (
	"slices"
	"testing"

	"github.com/trick77/maloney/internal/files"
)

// Production reads client code only where a pattern says so (files.File.Quiet).
// A case with its flaw in a file no scan would read measures nothing, and the
// run does not show it: the prompts get every file of a case.
func TestExpectedFilesAreRead(t *testing.T) {
	cases, err := LoadCorpus()
	if err != nil {
		t.Fatal(err)
	}
	client := 0
	for _, c := range cases {
		plan, err := files.Order(t.Context(), source(c.Files))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range c.Expected {
			f, ok := plan.File(e.File)
			if ok && f.Client {
				client++
			}
			if ok && f.Quiet {
				t.Errorf("%s: no scan reads %s, where %s is", c.Name, e.File, e.ID)
			}
		}
	}
	if client < 3 {
		t.Errorf("%d expected entries in client code, want the client cases told as such", client)
	}
}

// A client file without a framework import gets its module's language notes.
func TestEcosystemsOfClientFile(t *testing.T) {
	s := source{
		{Path: "package.json", Content: `{"dependencies":{"@angular/core":"20"}}`},
		{Path: "src/environments/environment.ts", Content: "export const environment = {};\n"},
		{Path: "src/a_test.go", Content: "package a\n"},
	}
	got := s.ecosystems([]string{"src/environments/environment.ts", "src/a_test.go"})
	if want := []files.Ecosystem{files.Angular, files.Go}; !slices.Equal(got, want) {
		t.Errorf("ecosystems = %q, want %q", got, want)
	}
}
