package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Why ValidateScanFindings dropped a finding, stored as findings.drop_reason:
// log vocabulary, do not reword.
const (
	// DropUnknownFile: the finding names a file the prompt did not show.
	DropUnknownFile = "unknown_file"
	// DropNoEvidence: no non-blank evidence line, only notes, or more than
	// maxQuoted lines.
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

// MaxEvidence is the most evidence lines a finding may quote, as the prompt
// and schema say.
const MaxEvidence = 5

// maxQuoted is the most evidence lines validation takes. A model that quotes
// a whole struct has proven more than asked, not less. All of them are kept:
// identity rests on their hashes, so a cut to some would make it depend on
// the line the model happened to cite.
const maxQuoted = 20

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
//   - 1 to maxQuoted non-blank evidence lines, each one a line of that file
//     (a gutter copied with it, an escaped indentation, a lost comment
//     marker or a string-literal wrapping forgiven; a note that matches
//     nothing left out);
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
	if ProseSecretLike(f.Headline, f.Explanation, f.Attack) {
		return f, DropSecretInText
	}
	quoted := quotedLines(f.Evidence, fa)
	if len(quoted) == 0 || len(quoted) > maxQuoted {
		return f, DropNoEvidence
	}
	if slices.ContainsFunc(quoted, func(q quotedLine) bool { return !q.found }) {
		return f, DropEvidenceNotFound
	}
	telling := tellingLines(quoted, fa)
	anchors := make([]uint64, len(telling))
	for i, q := range telling {
		anchors[i] = q.hash
	}
	line, ok := reanchor(f.Line, anchors, fa)
	if !ok {
		return f, DropAnchorMismatch
	}
	span := min(max(f.EndLine-f.Line, 0), MaxSpan)
	f.Line, f.EndLine = line, min(line+span, max(lastShown(fa), line))
	all := quoteForms(quoted)
	f.Evidence = quoteForms(telling)
	if !HasSecret(f) && SecretLike(strings.Join(all, "\n")) {
		// A line left out was the half that shows the other is a secret.
		f.Evidence = all
	}
	return f, ""
}

func quoteForms(quoted []quotedLine) []string {
	out := make([]string, len(quoted))
	for i, q := range quoted {
		out[i] = q.form
	}
	return out
}

// hasWordRE is a line with a letter or a digit in it, not brackets alone.
var hasWordRE = regexp.MustCompile(`[\p{L}\p{N}]`)

// tellingLines is the quotes a finding is placed and identified by. The few
// lines asked for are taken as they are. A whole block, sent as extra lines
// or in one entry, brings its brackets and its `if err != nil {` along: they
// would anchor the finding anywhere in the file, and tie it to every other
// that quotes one (Overlaps). Of a block only the lines the file has once
// count, or every line when there is none.
func tellingLines(quoted []quotedLine, fa FileIndex) []quotedLine {
	if len(quoted) <= MaxEvidence && !slices.ContainsFunc(quoted, func(q quotedLine) bool { return q.split }) {
		return quoted
	}
	var out []quotedLine
	for _, q := range quoted {
		if hasWordRE.MatchString(q.form) && len(linesWithHash(q.hash, fa.Shown)) == 1 {
			out = append(out, q)
		}
	}
	if len(out) == 0 {
		return quoted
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
// SecretLike on any evidence line or on all of them together (a key on one
// line, its literal on the next: neither half shows it), or the
// hardcoded_secret category, whose evidence is the secret by definition.
func HasSecret(f Finding) bool {
	return f.Category == CategoryHardcodedSecret || AnySecretLike(f.Evidence...) ||
		SecretLike(strings.Join(f.Evidence, "\n"))
}
