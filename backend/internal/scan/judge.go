package scan

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"

	"github.com/trick77/toolkit/llmwire"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/files"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/prompts"
)

// JudgeSchemaName is the judge schema's name on the wire.
const JudgeSchemaName = "security_judge"

// MaxProof is the most proof lines a critical verdict quotes, as the prompt
// and schema say.
const MaxProof = 6

// MaxNeeds is the most names the judge may ask for per candidate, as the
// prompt and schema say.
const MaxNeeds = 5

// Candidate is one kept scan finding shown to the judge under ID. IDs
// are the caller's, unique within one judge run, and stay the same over its
// rounds.
type Candidate struct {
	ID      int
	Finding Finding
}

// RenderCandidates is the judge's candidate list: one JSON object per
// line, so a candidate's text (another model's, written from untrusted
// code) cannot break out of its entry. "_None._" without one. Related names
// are not shown: the files they resolve to are.
func RenderCandidates(cands []Candidate) string {
	if len(cands) == 0 {
		return "_None._"
	}
	type entry struct {
		ID          int      `json:"id"`
		File        string   `json:"file"`
		Line        int      `json:"line"`
		EndLine     int      `json:"end_line"`
		Category    string   `json:"category"`
		Headline    string   `json:"headline"`
		Explanation string   `json:"explanation"`
		Attack      string   `json:"attack"`
		Evidence    []string `json:"evidence"`
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	for _, c := range cands {
		f := c.Finding
		ev := f.Evidence
		if ev == nil {
			ev = []string{}
		}
		// Encode writes the newline after each object.
		_ = enc.Encode(entry{
			ID: c.ID, File: f.File, Line: f.Line, EndLine: f.EndLine, Category: f.Category,
			Headline: f.Headline, Explanation: f.Explanation, Attack: f.Attack, Evidence: ev,
		})
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// RenderSecurityJudgePrompt fills the judge template in one pass, so a
// candidate or a file containing a placeholder stays literal. profile is the
// repository profile as text (RenderProfile), "" for none; notes are the
// repository's team notes; ecosystems are the shown files', whose language
// notes the prompt carries.
func RenderSecurityJudgePrompt(template, profile string, notes Notes, ecosystems []files.Ecosystem, cands []Candidate,
	shown []ShownFile) string {
	return strings.NewReplacer(
		prompts.JudgeNotesRules, notes.rules(prompts.NotesRulesJudge),
		prompts.JudgeLanguages, prompts.Languages(ecosystems),
		prompts.JudgeNotes, notes.section(),
		prompts.JudgeProfile, prompts.Section(ProfileHeading, profile),
		prompts.JudgeCandidates, RenderCandidates(cands),
		prompts.JudgeFiles, RenderShown(shown),
	).Replace(template)
}

// The judge's verdicts.
const (
	VerdictCritical    = "critical"
	VerdictNotCritical = "not_critical"
	VerdictDropped     = "dropped"
)

// JudgeVerdicts are the verdicts the judge may give.
var JudgeVerdicts = []string{VerdictCritical, VerdictNotCritical, VerdictDropped}

// ReasonNotAttackerControlled is the judge's reason for a candidate whose
// sink no attacker feeds; only valid with verdict dropped, on a candidate of
// inputCategories.
const ReasonNotAttackerControlled = "not_attacker_controlled"

// inputCategories are the categories that need input an attacker controls.
// It mirrors security_judge.txt.
var inputCategories = []string{"injection", "path_traversal", "ssrf", "xss", "unsafe_deserialization"}

// JudgeReasons are the reason ids security_judge.txt lists, in its order.
var JudgeReasons = []string{
	"critical", "needs_privileged_access", "limited_impact", "path_not_shown", "test_or_example",
	"local_only", ReasonNotAttackerControlled, "not_a_vulnerability", "placeholder_secret", "out_of_scope",
}

// ReasonTeamNotes is the judge's reason for a candidate only a fact in the
// team notes keeps from critical, so that a reader sees what the verdict rests
// on. Offered and accepted only when the prompt has notes, and only with
// verdict not_critical, never dropped. The verdict outlives the notes: a judged
// finding is not judged again when they change.
const ReasonTeamNotes = "team_notes"

// judgeReasons are the reasons a judge call may give.
func judgeReasons(notes Notes) []string {
	if notes.None() {
		return JudgeReasons
	}
	return append(slices.Clone(JudgeReasons), ReasonTeamNotes)
}

// JudgeVerdict is the judge's rating of one candidate, unchecked.
type JudgeVerdict struct {
	ID      int
	Verdict string
	Reason  string
	Proof   []string
}

// JudgeNeed is what the judge asks to see before it rates a candidate it
// left without a verdict: file or symbol names, untrusted, only ever handed
// to files.Plan.Resolve.
type JudgeNeed struct {
	ID    int
	Names []string
}

// JudgeAnswer is one judge answer, unchecked (CheckVerdicts).
type JudgeAnswer struct {
	Verdicts []JudgeVerdict
	Needs    []JudgeNeed
}

// JudgeSchema is the judge's strict response schema, the same every round:
// needs given in the last one count for nothing (Judge). notes are the
// prompt's: with any there is one reason more (ReasonTeamNotes).
func JudgeSchema(notes Notes) llm.Schema {
	needs := map[string]any{
		"type": "array",
		"items": map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []any{"id", "names"},
			"properties": map[string]any{
				"id":    map[string]any{"type": "integer"},
				"names": nameList(MaxNeeds),
			},
		},
	}
	return llm.Schema{
		Name: JudgeSchemaName,
		Schema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []any{"verdicts", "needs"},
			"properties": map[string]any{
				"verdicts": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type":                 "object",
						"additionalProperties": false,
						"required":             []any{"id", "verdict", "reason", "proof"},
						"properties": map[string]any{
							"id":      map[string]any{"type": "integer"},
							"verdict": map[string]any{"type": "string", "enum": enumValues(JudgeVerdicts)},
							"reason":  map[string]any{"type": "string", "enum": enumValues(judgeReasons(notes))},
							"proof": map[string]any{
								"type": "array", "maxItems": MaxProof,
								"items": map[string]any{"type": "string"},
							},
						},
					},
				},
				"needs": needs,
			},
		},
	}
}

// ParseSecurityJudge reads the judge's envelope, verdicts as given:
// CheckVerdicts decides what they count for. The object is cut out of a
// fenced or prose-wrapped answer first. An answer with no verdicts array is
// unparseable; needs are optional. An id that is no integer reads as -1, an
// id no candidate has. A need's names are cleaned and capped at MaxNeeds; a
// need without a usable name, or for an id already asked about, is left out.
func ParseSecurityJudge(content string) (JudgeAnswer, bool) {
	obj, ok := llmwire.JSONObject(content)
	if !ok {
		return JudgeAnswer{}, false
	}
	var raw struct {
		Verdicts *[]struct {
			ID      json.RawMessage `json:"id"`
			Verdict string          `json:"verdict"`
			Reason  string          `json:"reason"`
			Proof   []string        `json:"proof"`
		} `json:"verdicts"`
		Needs []struct {
			ID    json.RawMessage `json:"id"`
			Names []string        `json:"names"`
		} `json:"needs"`
	}
	if json.Unmarshal([]byte(obj), &raw) != nil || raw.Verdicts == nil {
		return JudgeAnswer{}, false
	}
	out := JudgeAnswer{Verdicts: []JudgeVerdict{}}
	for _, v := range *raw.Verdicts {
		out.Verdicts = append(out.Verdicts, JudgeVerdict{
			ID:      jsonInt(v.ID, -1),
			Verdict: strings.TrimSpace(v.Verdict),
			Reason:  strings.TrimSpace(v.Reason),
			Proof:   v.Proof,
		})
	}
	for _, n := range raw.Needs {
		id := jsonInt(n.ID, -1)
		names := cleanNames(n.Names, MaxNeeds)
		if len(names) == 0 || slices.ContainsFunc(out.Needs, func(x JudgeNeed) bool { return x.ID == id }) {
			continue
		}
		out.Needs = append(out.Needs, JudgeNeed{ID: id, Names: names})
	}
	return out, true
}

// ReasonProofNotFound is the reason a critical verdict whose proof quotes
// no shown line is lowered to not_critical with. Log vocabulary, like the
// judge's own reasons.
const ReasonProofNotFound = "proof_not_found"

// ReasonUndecided is the reason a candidate the judge left without a verdict
// gets with the lower verdict, not_critical, once the rounds are over: it
// asked for nothing, nothing it asked for could be shown, or the last round
// passed. Log vocabulary.
const ReasonUndecided = "undecided"

// JudgedCandidate is one candidate with the judge's checked verdict.
// Judged false: the judge gave it no usable verdict; Verdict, Reason and
// Proof are then empty.
type JudgedCandidate struct {
	Candidate Candidate
	Verdict   string
	Reason    string
	Proof     []string
	Judged    bool
}

// CheckVerdicts applies the judge's answer bluntly, one entry per
// candidate, in input order:
//
//   - a verdict for an id no candidate has is ignored: the judge cannot add;
//   - a duplicate id keeps its first verdict;
//   - an unknown verdict or reason, or a pair the prompt forbids (verdict
//     critical without reason critical, reason critical without verdict
//     critical, reason not_attacker_controlled without verdict dropped or on
//     a category outside inputCategories, or reason team_notes without
//     verdict not_critical or in a prompt without notes), counts as no
//     verdict;
//   - critical whose proof has no line found in any shown file is lowered
//     to not_critical, reason ReasonProofNotFound;
//   - a candidate with no verdict stays Judged false.
//
// notes are the ones the prompt had.
func CheckVerdicts(cands []Candidate, verdicts []JudgeVerdict, idx Index, notes Notes) []JudgedCandidate {
	reasons := judgeReasons(notes)
	first := map[int]JudgeVerdict{}
	for _, v := range verdicts {
		if _, seen := first[v.ID]; !seen {
			first[v.ID] = v
		}
	}
	out := make([]JudgedCandidate, 0, len(cands))
	for _, c := range cands {
		jc := JudgedCandidate{Candidate: c}
		v, ok := first[c.ID]
		if ok && slices.Contains(JudgeVerdicts, v.Verdict) && slices.Contains(reasons, v.Reason) &&
			(v.Verdict == VerdictCritical) == (v.Reason == VerdictCritical) &&
			(v.Reason != ReasonTeamNotes || v.Verdict == VerdictNotCritical) &&
			(v.Reason != ReasonNotAttackerControlled ||
				v.Verdict == VerdictDropped && slices.Contains(inputCategories, c.Finding.Category)) {
			jc.Verdict, jc.Reason, jc.Proof, jc.Judged = v.Verdict, v.Reason, v.Proof, true
			if jc.Verdict == VerdictCritical && !proofShown(v.Proof, idx) {
				jc.Verdict, jc.Reason = VerdictNotCritical, ReasonProofNotFound
			}
		}
		out = append(out, jc)
	}
	return out
}

// proofShown reports whether any proof entry is in a shown file, by the
// matcher evidence is checked with: every line of the entry, so a real `}`
// does not vouch for an invented line sent with it.
func proofShown(proof []string, idx Index) bool {
	for _, p := range proof {
		for _, fa := range idx {
			q := quotedLines([]string{p}, fa)
			if len(q) > 0 && !slices.ContainsFunc(q, func(l quotedLine) bool { return !l.found }) {
				return true
			}
		}
	}
	return false
}

// maxJudgeFiles is the most distinct candidate files one judge run shows;
// the candidates in further files stay unjudged.
const maxJudgeFiles = 10

// judgeContext is how many lines a judge excerpt shows on each side of a
// candidate's span when the whole files do not fit.
const judgeContext = 150

// judgePaths is the distinct files of the candidates in candidate order,
// at most max; the candidates in those files, and how many are left out.
func judgePaths(cands []Candidate, max int) (paths []string, in []Candidate, left int) {
	for _, c := range cands {
		if !slices.Contains(paths, c.Finding.File) {
			if len(paths) == max {
				left++
				continue
			}
			paths = append(paths, c.Finding.File)
		}
		in = append(in, c)
	}
	return paths, in, left
}

// judgeWindows cuts content to the lines within n of each span [line,
// end_line] (an end before the line counts as the line, a span is capped
// at MaxSpan lines past it), windows that overlap or touch merged, in file
// order, with real line numbers via StartLine. A span past the file's end
// shows nothing.
func judgeWindows(path, content string, spans [][2]int, n int) []chunk.File {
	js := make([]judgeSpan, len(spans))
	for i, s := range spans {
		js[i] = judgeSpan{line: s[0], end: s[1], n: n}
	}
	return spanWindows(path, splitLines(content), js)
}

// judgeSpan is one span [line, end] to show with n lines on each side.
type judgeSpan struct{ line, end, n int }

// spanWindows is judgeWindows over a file's lines, each span with its own
// context.
func spanWindows(path string, lines []string, spans []judgeSpan) []chunk.File {
	if len(lines) == 0 {
		return nil
	}
	type win struct{ a, b int }
	var ws []win
	for _, s := range spans {
		lo := max(s.line, 1)
		hi := min(max(s.end, lo), lo+MaxSpan)
		if lo > len(lines) {
			continue
		}
		ws = append(ws, win{max(lo-s.n, 1), min(hi+s.n, len(lines))})
	}
	slices.SortFunc(ws, func(x, y win) int { return x.a - y.a })
	var merged []win
	for _, w := range ws {
		if k := len(merged) - 1; k >= 0 && w.a <= merged[k].b+1 {
			merged[k].b = max(merged[k].b, w.b)
			continue
		}
		merged = append(merged, w)
	}
	out := make([]chunk.File, 0, len(merged))
	for _, w := range merged {
		out = append(out, chunk.File{Path: path, Content: strings.Join(lines[w.a-1:w.b], ""), StartLine: w.a})
	}
	return out
}
