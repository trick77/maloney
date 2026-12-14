// Package prompts holds the model prompts, compiled into the binary: there is
// no file to mount over, and none to miss at startup.
//
// The fixed text of a template comes first and the large, per-chunk blocks
// last, so the text before the first block that changes between chunks is a
// cacheable prefix. Each optional block placeholder sits glued to the start
// of the heading after it: an empty block leaves the template as if the
// placeholder were not there, a filled one (Section) ends in a blank line.
package prompts

import (
	_ "embed"
	"slices"
	"strings"

	"github.com/trick77/maloney/internal/files"
)

// SecurityScan looks for vulnerabilities in a chunk of whole repository
// files at one commit, no diff. The language notes stand above the untrusted
// input line, as instructions; the repository profile, derived from the
// repository's own code, below it. {scan_files} is the last placeholder.
//
//go:embed security_scan.txt
var SecurityScan string

// SecurityJudge rates the scan's candidates, sceptically, on the shown code;
// it never adds a finding. Placeholders as in SecurityScan; {judge_files} is
// the last.
//
//go:embed security_judge.txt
var SecurityJudge string

// SecurityProfile describes a repository from a few of its files (build,
// security configuration, entry points, README) for the scan and judge
// prompts of one scan: context, never a finding. {profile_files} is the last
// placeholder.
//
//go:embed security_profile.txt
var SecurityProfile string

// Placeholders of the security scan, judge and profile templates.
const (
	ProfileRepo     = "{profile_repo}"
	ProfileFiles    = "{profile_files}"
	ScanRepo        = "{scan_repo}"
	ScanProfile     = "{scan_profile}"
	ScanLanguages   = "{scan_languages}"
	ScanFiles       = "{scan_files}"
	JudgeProfile    = "{judge_profile}"
	JudgeLanguages  = "{judge_languages}"
	JudgeCandidates = "{judge_candidates}"
	JudgeFiles      = "{judge_files}"
)

var (
	//go:embed lang_java.txt
	langJava string
	//go:embed lang_go.txt
	langGo string
	//go:embed lang_tsjs.txt
	langTSJS string
	//go:embed lang_angular.txt
	langAngular string
	//go:embed lang_react.txt
	langReact string
	//go:embed lang_python.txt
	langPython string
)

// languageBlocks are the notes per ecosystem: where the framework's
// untrusted input comes from, its sinks, and the safe patterns that are not
// findings. files.Other has none.
var languageBlocks = map[files.Ecosystem]string{
	files.Java:    langJava,
	files.Go:      langGo,
	files.TSJS:    langTSJS,
	files.Angular: langAngular,
	files.React:   langReact,
	files.Python:  langPython,
}

// LanguagesHeading is the heading Languages puts over the notes.
const LanguagesHeading = "Language notes"

// Languages is the language notes section for a chunk's ecosystems, sorted
// and deduplicated here so the same set always renders the same bytes; ""
// when no ecosystem has notes.
func Languages(ecosystems []files.Ecosystem) string {
	set := slices.Clone(ecosystems)
	slices.Sort(set)
	set = slices.Compact(set)
	var blocks []string
	for _, e := range set {
		if b := strings.TrimSpace(languageBlocks[e]); b != "" {
			blocks = append(blocks, b)
		}
	}
	return Section(LanguagesHeading, strings.Join(blocks, "\n\n"))
}

// Section is an optional block as a template placeholder takes it: a "## "
// heading, the body trimmed and a blank line after it; "" for a blank body,
// so the template reads as if the block were not there.
func Section(heading, body string) string {
	body = strings.TrimSpace(body)
	if body == "" {
		return ""
	}
	return "## " + heading + "\n\n" + body + "\n\n"
}
