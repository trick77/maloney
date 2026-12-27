package scan

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"slices"
	"strconv"
	"strings"
)

// Why ValidateScanFindings dropped a finding, stored as findings.drop_reason:
// log vocabulary, do not reword.
const (
	// DropUnknownFile: the finding names a file the prompt did not show.
	DropUnknownFile = "unknown_file"
	// DropNoEvidence: no non-blank evidence line, or only notes.
	DropNoEvidence = "no_evidence"
	// DropEvidenceNotFound: a quoted line is not in the finding's file. A
	// line of another shown file does not count: the scan has no cross-file
	// evidence.
	DropEvidenceNotFound = "evidence_not_found"
	// DropAnchorMismatch: the evidence is not near `line` and its first line
	// is not unique in the file, so there is no line to move it to.
	DropAnchorMismatch = "anchor_mismatch"
	// DropSecretInText: headline, explanation or attack carry a secret-like
	// token. Evidence is not checked: a hardcoded secret's evidence line is
	// the secret.
	DropSecretInText = "secret_in_text"
	// DropUnknownCategory: the category is none of Categories.
	DropUnknownCategory = "unknown_category"
)

// MaxEvidence is the most evidence lines a finding keeps. The prompt and
// schema ask for no more, but a model does not always hold to it.
const MaxEvidence = 5

// MaxSpan is the most lines a finding's span may reach past its line: a
// bogus end_line (999999) would otherwise make the judge's excerpt the
// whole file.
const MaxSpan = 200

// Drop is one finding ValidateScanFindings refused, as the model sent it,
// with the reason.
type Drop struct {
	Finding Finding
	Reason  string
}

// Validation is ValidateScanFindings' verdict on one answer's findings.
type Validation struct {
	Kept    []Finding
	Dropped []Drop
}

// ValidateScanFindings checks every finding against the files the prompt
// showed (IndexFiles). Blunt, never a second model; kept findings come back
// in input order.
//
//   - the file must be a shown path (an a/ or b/ prefix resolved);
//   - the category must be one of Categories;
//   - headline, explanation and attack carry no secret-like token;
//   - at least one non-blank evidence line, every one a line of that file (a
//     gutter copied with it, an escaped indentation, a lost comment marker
//     or a string-literal wrapping forgiven; a note that matches nothing
//     left out); of more than MaxEvidence the ones nearest the line stay;
//   - `line` must sit within anchorSlack of an evidence line, else the
//     finding moves to the first evidence line when that is unique in the
//     file, else it is dropped. A moved finding keeps its span: EndLine
//     moves with it;
//   - the span is capped at MaxSpan lines and EndLine at the file's last
//     shown line.
//
// A kept finding's Evidence is the lines as matched (Fingerprint and
// EvidenceHashes hash them), its EndLine at least its Line.
func ValidateScanFindings(findings []Finding, idx Index) Validation {
	var v Validation
	for _, f := range findings {
		orig := f
		f.File = shownPath(f.File, idx)
		kept, reason := validateOne(f, idx)
		if reason != "" {
			v.Dropped = append(v.Dropped, Drop{Finding: orig, Reason: reason})
			continue
		}
		v.Kept = append(v.Kept, kept)
	}
	return v
}

func validateOne(f Finding, idx Index) (Finding, string) {
	fa, ok := idx[f.File]
	if !ok {
		return f, DropUnknownFile
	}
	if !slices.Contains(Categories, f.Category) {
		return f, DropUnknownCategory
	}
	if AnySecretLike(f.Headline, f.Explanation, f.Attack) {
		return f, DropSecretInText
	}
	quoted := quotedLines(f.Evidence, fa)
	if len(quoted) == 0 {
		return f, DropNoEvidence
	}
	anchors := make([]uint64, 0, len(quoted))
	for _, q := range quoted {
		if !q.found {
			return f, DropEvidenceNotFound
		}
		anchors = append(anchors, q.hash)
	}
	line, ok := reanchor(f.Line, anchors, fa)
	if !ok {
		return f, DropAnchorMismatch
	}
	span := min(max(f.EndLine-f.Line, 0), MaxSpan)
	f.Line, f.EndLine = line, min(line+span, max(lastShown(fa), line))
	f.Evidence = nil
	for _, q := range closestQuotes(quoted, line, fa) {
		f.Evidence = append(f.Evidence, q.form)
	}
	return f, ""
}

// closestQuotes is the MaxEvidence matched quotes nearest line, in quoted
// order; all of them when there are no more. A model that quotes a whole
// struct has proven more than asked, not less, but its first lines are
// seldom the ones that show the flaw.
func closestQuotes(quoted []quotedLine, line int, fa FileIndex) []quotedLine {
	if len(quoted) <= MaxEvidence {
		return quoted
	}
	type ranked struct{ at, dist int }
	rank := make([]ranked, len(quoted))
	for i, q := range quoted {
		rank[i] = ranked{i, math.MaxInt}
		for _, n := range linesWithHash(q.hash, fa.Shown) {
			rank[i].dist = min(rank[i].dist, max(n-line, line-n))
		}
	}
	slices.SortStableFunc(rank, func(a, b ranked) int { return cmp.Compare(a.dist, b.dist) })
	rank = rank[:MaxEvidence]
	slices.SortFunc(rank, func(a, b ranked) int { return cmp.Compare(a.at, b.at) })
	out := make([]quotedLine, len(rank))
	for i, r := range rank {
		out[i] = quoted[r.at]
	}
	return out
}

// lastShown is the file's last shown line, 0 when none is.
func lastShown(fa FileIndex) int {
	n := 0
	for k := range fa.Shown {
		n = max(n, k)
	}
	return n
}

// Fingerprint is a finding's exact fingerprint, stored as data, not
// identity (Overlaps is): project, repo, category, file and the hashes of
// its non-blank evidence lines, sorted and de-duplicated; never the line
// number, so code moving down a file keeps it. Hex sha256. Meant for a kept
// finding, whose evidence ValidateScanFindings set to the lines as matched:
// a copied gutter or a lost comment marker then hashes like the line
// itself.
func Fingerprint(project, repo string, f Finding) string {
	var hashes []uint64
	for _, e := range f.Evidence {
		if strings.TrimSpace(e) != "" {
			hashes = append(hashes, hashLine(e))
		}
	}
	slices.Sort(hashes)
	hashes = slices.Compact(hashes)
	h := sha256.New()
	// NUL separates the fields: it is in no project key, repo slug or path.
	for _, s := range []string{project, repo, f.Category, f.File} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	for _, x := range hashes {
		h.Write([]byte(strconv.FormatUint(x, 16)))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// HasSecret reports whether a finding's evidence may carry a secret:
// SecretLike on any evidence line, or the hardcoded_secret category, whose
// evidence is the secret by definition.
func HasSecret(f Finding) bool {
	return f.Category == CategoryHardcodedSecret || AnySecretLike(f.Evidence...)
}
