package scan

import (
	"slices"
	"strings"
)

// Standing is a stored finding as it stands in content, its file's current
// text: the evidence cut to the lines the file still holds, Line and EndLine
// around where those are now. For an open finding a scan missed, which goes
// to the judge again (recheck). false, and no finding, when no line stands:
// exactly when EvidenceHashes(f) and LineHashes(content) share none.
//
// The caller always passes the judged row, never an earlier sighting, so
// evidence does not shrink from recheck to recheck.
//
// An entry with a newline in it is matched whole, as EvidenceHashes hashes
// it: a stored one is a single line of the file the model wrapped. Its parts
// would carry hashes the stored finding does not have.
func Standing(f Finding, content string) (Finding, bool) {
	// Each line's place nearest f.Line, the lower on a tie.
	nearest := map[string]int{}
	n := 0
	for line := range strings.SplitSeq(content, "\n") {
		n++
		h := identityHash(line)
		if h == "" {
			continue
		}
		if at, ok := nearest[h]; !ok || abs(n-f.Line) < abs(at-f.Line) {
			nearest[h] = n
		}
	}

	var evidence []string
	var at []int
	for _, e := range f.Evidence {
		if n, ok := nearest[identityHash(e)]; ok {
			evidence = append(evidence, e)
			at = append(at, n)
		}
	}
	if len(at) == 0 {
		return Finding{}, false
	}
	f.Evidence = evidence
	f.Related = slices.Clone(f.Related)
	f.Line = slices.Min(at)
	f.EndLine = min(slices.Max(at), f.Line+MaxSpan)
	return f, true
}
