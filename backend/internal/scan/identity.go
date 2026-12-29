package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
)

// A finding's identity is overlap: the same file and at least one shared
// evidence line hash. Category is deliberately not part of it: the baseline
// eval had one IDOR reported twice in one answer, as auth_bypass and as
// data_exposure, which would have been two comments for one flaw. Team,
// project and repo are the caller's scope: it compares only findings and
// mutes of one repo.
//
// Known limit, accepted: two findings quoting the same trivial line (a lone
// `}`) overlap though they are about different flaws, and a mute matches a
// little wider than the finding it was given on.

// EvidenceHashes is one stable hash per non-blank evidence line, after
// normalisation (trimmed, inner whitespace runs collapsed; case kept),
// sorted and de-duplicated; stored as findings.evidence_hashes. Hex sha256,
// so a release never changes a stored hash. Meant for a kept finding, whose
// evidence ValidateScanFindings set to the lines as matched.
func EvidenceHashes(f Finding) []string {
	out := []string{}
	for _, e := range f.Evidence {
		if h := identityHash(e); h != "" {
			out = append(out, h)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// identityHash is one line's hash in EvidenceHashes, "" for a blank line.
func identityHash(line string) string {
	n := normalize(line)
	if n == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(n))
	return hex.EncodeToString(sum[:])
}

// LineHashes are the hashes of content's non-blank lines as EvidenceHashes
// makes them: a finding whose hashes share none with its file's LineHashes
// quotes nothing the file still holds.
func LineHashes(content string) map[string]bool {
	out := map[string]bool{}
	for line := range strings.SplitSeq(content, "\n") {
		if h := identityHash(line); h != "" {
			out[h] = true
		}
	}
	return out
}

// Overlaps reports whether two findings are one: the same file and at least
// one shared evidence hash.
func Overlaps(fileA string, hashesA []string, fileB string, hashesB []string) bool {
	if fileA != fileB {
		return false
	}
	for _, h := range hashesA {
		if slices.Contains(hashesB, h) {
			return true
		}
	}
	return false
}

// Repeat is a kept finding that overlaps an earlier one of the same answer:
// Of is that one's index in Answer.Kept. Stored with status repeat and
// repeat_of naming the earlier row, which the caller inserts first.
type Repeat struct {
	Finding Finding
	Of      int
}

// Answer is one scan answer sorted for storing: Kept waits for the judge
// (unjudged), Repeats repeat a kept finding (repeat), Dropped failed
// validation (dropped_validation, with the reason).
type Answer struct {
	Kept    []Finding
	Repeats []Repeat
	Dropped []Drop
}

// Settle validates an answer's findings against the shown files and dedupes
// what is kept (Dedupe).
func Settle(findings []Finding, idx Index) Answer {
	v := ValidateScanFindings(findings, idx)
	kept, repeats := Dedupe(v.Kept)
	return Answer{Kept: kept, Repeats: repeats, Dropped: v.Dropped}
}

// Dedupe marks every validated finding that overlaps an earlier kept one of
// the same answer as a repeat of it: first in answer order wins. Only kept
// findings are compared against, so with A{h1}, B{h1,h2} and C{h2}, B
// repeats A and C stays kept.
func Dedupe(validated []Finding) ([]Finding, []Repeat) {
	var kept []Finding
	var keptHashes [][]string
	var repeats []Repeat
	for _, f := range validated {
		hashes := EvidenceHashes(f)
		of := -1
		for i, k := range kept {
			if Overlaps(f.File, hashes, k.File, keptHashes[i]) {
				of = i
				break
			}
		}
		if of >= 0 {
			repeats = append(repeats, Repeat{Finding: f, Of: of})
			continue
		}
		kept = append(kept, f)
		keptHashes = append(keptHashes, hashes)
	}
	return kept, repeats
}

// Known is a stored finding or mute of the repo, as Overlaps compares it.
type Known struct {
	ID     int64
	File   string
	Hashes []string
}

// MatchKnown says, per finding in order, the ids of the known findings or
// mutes it overlaps, in known's order; nil for none. The caller asks it of
// the rows already judged, those in the open report PR and the mutes, all
// of the same repo.
func MatchKnown(findings []Finding, known []Known) [][]int64 {
	out := make([][]int64, len(findings))
	for i, f := range findings {
		hashes := EvidenceHashes(f)
		for _, k := range known {
			if Overlaps(f.File, hashes, k.File, k.Hashes) {
				out[i] = append(out[i], k.ID)
			}
		}
	}
	return out
}
