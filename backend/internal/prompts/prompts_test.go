package prompts

import (
	"regexp"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/files"
)

var placeholderRE = regexp.MustCompile(`\{[a-z_]+\}`)

// Each placeholder once, the big file block last, and every optional block
// glued to the heading after it, after a blank line: what keeps an empty
// block from leaving debris.
func TestSecurityPromptPlaceholders(t *testing.T) {
	for name, c := range map[string]struct {
		text     string
		want     []string
		optional []string
	}{
		"security scan":  {SecurityScan, []string{ScanLanguages, ScanRepo, ScanProfile, ScanFiles}, []string{ScanLanguages, ScanProfile}},
		"security judge": {SecurityJudge, []string{JudgeLanguages, JudgeProfile, JudgeCandidates, JudgeFiles}, []string{JudgeLanguages, JudgeProfile}},
	} {
		all := placeholderRE.FindAllString(c.text, -1)
		if strings.Join(all, " ") != strings.Join(c.want, " ") {
			t.Errorf("%s placeholders = %v, want %v in that order", name, all, c.want)
		}
		for _, ph := range c.optional {
			if !regexp.MustCompile(`\n\n` + regexp.QuoteMeta(ph) + `## [A-Z]`).MatchString(c.text) {
				t.Errorf("%s: %s does not start a heading line after a blank line", name, ph)
			}
		}
	}
}

// The language notes are instructions, above the untrusted input line; the
// repository profile comes from the repository's code, below it.
func TestSecurityPromptTrustBoundary(t *testing.T) {
	for name, c := range map[string]struct{ text, langs, profile string }{
		"security scan":  {SecurityScan, ScanLanguages, ScanProfile},
		"security judge": {SecurityJudge, JudgeLanguages, JudgeProfile},
	} {
		line := strings.Index(c.text, "## Untrusted input")
		if line < 0 || strings.Index(c.text, c.langs) > line || strings.Index(c.text, c.profile) < line {
			t.Errorf("%s: languages must stand above the untrusted input line, the profile below it", name)
		}
	}
}

func fill(template string, blocks map[string]string) string {
	var pairs []string
	for _, ph := range placeholderRE.FindAllString(template, -1) {
		pairs = append(pairs, ph, blocks[ph])
	}
	return strings.NewReplacer(pairs...).Replace(template)
}

func TestEmptyBlocksLeaveNoDebris(t *testing.T) {
	for name, text := range map[string]string{"security scan": SecurityScan, "security judge": SecurityJudge} {
		got := fill(text, map[string]string{ScanFiles: "F", ScanRepo: "R", JudgeCandidates: "C", JudgeFiles: "F"})
		if strings.Contains(got, "\n\n\n") || placeholderRE.MatchString(got) {
			t.Errorf("%s with empty blocks:\n%s", name, got)
		}
		full := fill(text, map[string]string{
			ScanLanguages: Languages([]files.Ecosystem{files.Go}), ScanProfile: Section("Repository profile", "p"),
			JudgeLanguages: Languages([]files.Ecosystem{files.Go}), JudgeProfile: Section("Repository profile", "p"),
			ScanFiles: "F", ScanRepo: "R", JudgeCandidates: "C", JudgeFiles: "F",
		})
		if strings.Contains(full, "\n\n\n") || !strings.Contains(full, "\n\n## Language notes\n\n### Go\n") ||
			!strings.Contains(full, "\n\n## Repository profile\n\np\n\n## ") {
			t.Errorf("%s with blocks:\n%s", name, full)
		}
	}
}

func TestLanguages(t *testing.T) {
	heads := func(s string) []string {
		var out []string
		for _, m := range regexp.MustCompile(`(?m)^### (.+)$`).FindAllStringSubmatch(s, -1) {
			out = append(out, strings.Fields(m[1])[0])
		}
		return out
	}
	if got := Languages(nil); got != "" {
		t.Errorf("no ecosystem: %q", got)
	}
	if got := Languages([]files.Ecosystem{files.Other}); got != "" {
		t.Errorf("other has no notes: %q", got)
	}
	a := Languages([]files.Ecosystem{files.React, files.Go, files.Other, files.Go, files.Java})
	b := Languages([]files.Ecosystem{files.Java, files.React, files.Go})
	if a != b {
		t.Error("the same set rendered differently")
	}
	if got := strings.Join(heads(a), ","); got != "Go,Java,React" {
		t.Errorf("blocks %s, want Go,Java,React (sorted by ecosystem)", got)
	}
	if !strings.HasPrefix(a, "## "+LanguagesHeading+"\n\n") || !strings.HasSuffix(a, "\n\n") || strings.Contains(a, "\n\n\n") {
		t.Errorf("section shape:\n%q", a)
	}
}

// Every ecosystem but other has a short block of its own.
func TestLanguageBlocks(t *testing.T) {
	for _, e := range []files.Ecosystem{files.Java, files.Go, files.TSJS, files.Angular, files.React, files.Python} {
		b := strings.TrimSpace(languageBlocks[e])
		if !strings.HasPrefix(b, "### ") {
			t.Errorf("%s: block missing or without its heading", e)
		}
		if n := strings.Count(b, "\n") + 1; n > 15 {
			t.Errorf("%s: %d lines, keep it under 15", e, n)
		}
		if got := Languages([]files.Ecosystem{e}); !strings.Contains(got, b) {
			t.Errorf("%s: Languages does not carry its block", e)
		}
	}
}

func TestSection(t *testing.T) {
	if Section("H", " \n ") != "" {
		t.Error("a blank body is no section")
	}
	if got := Section("H", "\nbody\n"); got != "## H\n\nbody\n\n" {
		t.Errorf("got %q", got)
	}
}
