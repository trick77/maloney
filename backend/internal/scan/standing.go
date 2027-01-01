package scan

import (
	"cmp"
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
//
// The lines are placed around an anchor, the one the file holds least often
// (on a tie the one standing nearest f.Line, then the first), at its place
// nearest f.Line; each other line at its place nearest the anchor. Placed by
// f.Line alone, a common line (`}`) near the old position would pull the span
// off code that moved far. A place is the lower one on a tie.
//
// Lines further apart than MaxSpan do not fit one span: it is then the one
// that holds the anchor and the most placed lines, the lowest on a tie. The
// evidence keeps the lines outside it.
func Standing(f Finding, content string) (Finding, bool) {
	// places are the lines of content holding each evidence line, ascending.
	places := map[string][]int{}
	for _, h := range EvidenceHashes(f) {
		places[h] = nil
	}
	n := 0
	for line := range strings.SplitSeq(content, "\n") {
		n++
		h := identityHash(line)
		if at, quoted := places[h]; quoted {
			places[h] = append(at, n)
		}
	}

	var evidence []string
	var found [][]int // the places of each line of evidence
	for _, e := range f.Evidence {
		if at := places[identityHash(e)]; len(at) > 0 {
			evidence = append(evidence, e)
			found = append(found, at)
		}
	}
	if len(found) == 0 {
		return Finding{}, false
	}
	anchor := nearest(slices.MinFunc(found, func(a, b []int) int {
		return cmp.Or(cmp.Compare(len(a), len(b)),
			cmp.Compare(abs(nearest(a, f.Line)-f.Line), abs(nearest(b, f.Line)-f.Line)))
	}), f.Line)
	placed := make([]int, len(found))
	for i, at := range found {
		placed[i] = nearest(at, anchor)
	}
	f.Evidence = evidence
	f.Related = slices.Clone(f.Related)
	f.Line, f.EndLine = spanAround(anchor, placed)
	return f, true
}

// nearest is the line of at, ascending and not empty, nearest to line, the
// lower on a tie.
func nearest(at []int, line int) int {
	return slices.MinFunc(at, func(a, b int) int { return cmp.Compare(abs(a-line), abs(b-line)) })
}

// spanAround is the span of at most MaxSpan from one placed line to another
// that holds anchor, one of them, and the most of them, the lowest on a tie.
func spanAround(anchor int, placed []int) (from, to int) {
	placed = slices.Compact(slices.Sorted(slices.Values(placed)))
	most := 0
	for i, lo := range placed {
		if lo > anchor {
			break
		}
		if anchor-lo > MaxSpan {
			continue
		}
		j := i
		for j+1 < len(placed) && placed[j+1]-lo <= MaxSpan {
			j++
		}
		if j-i+1 > most {
			most, from, to = j-i+1, lo, placed[j]
		}
	}
	return from, to
}
