package status

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/report"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

// The findings list of the Findings tab. Its texts come from a model that read
// untrusted repository content, and from reviewers: they reach the template as
// plain strings, which html/template escapes, never as template.HTML or a URL.
// Evidence and proof are masked as in the PR comments (report.QuotedLines).

// ListLimit is the most findings a team's list shows.
const ListLimit = 200

// choice is a value of a list filter: what it is called in the query and on
// the page, and what the store is asked to keep, nil for all.
type choice struct {
	value, label string
	keep         []string
}

// The filters' values, the default first.
var (
	stateChoices = []choice{
		{"open", "Open", []string{store.StateOpen}},
		{"resolved", "Resolved", []string{store.StateResolved}},
		{"muted", "Muted", []string{store.StateMuted}},
		{"all", "All", nil},
	}
	verdictChoices = []choice{
		{"all", "All", nil},
		{"critical", "Critical", []string{store.FindingCritical}},
		{"not_critical", "Not critical", []string{store.FindingNotCritical}},
	}
)

// listFilter is what the request asks the lists for.
type listFilter struct {
	state, verdict choice
}

// filterOf reads the filter off a query; a value that is none of the choices
// is the default.
func filterOf(q url.Values) listFilter {
	pick := func(from []choice, value string) choice {
		for _, c := range from {
			if c.value == value {
				return c
			}
		}
		return from[0]
	}
	return listFilter{state: pick(stateChoices, q.Get("state")), verdict: pick(verdictChoices, q.Get("verdict"))}
}

// listHref is the team's Findings tab under f, relative as the tabs' links
// are, at the list. Defaults are left out.
func (d Deps) listHref(t *config.Team, f listFilter) string {
	q := url.Values{}
	if f.state.value != stateChoices[0].value {
		q.Set("state", f.state.value)
	}
	if f.verdict.value != verdictChoices[0].value {
		q.Set("verdict", f.verdict.value)
	}
	return d.href(t, "findings", q, "judged")
}

// filterView is one filter as a row of links.
type filterView struct {
	Label   string
	Choices []tabView
}

// filters are the list's two filters with the request's choice marked.
func (d Deps) filters(t *config.Team) []filterView {
	f := d.filter
	state, verdict := filterView{Label: "State"}, filterView{Label: "Verdict"}
	for _, c := range stateChoices {
		to := listFilter{state: c, verdict: f.verdict}
		state.Choices = append(state.Choices, tabView{Label: c.label, Href: d.listHref(t, to), Current: c.value == f.state.value})
	}
	for _, c := range verdictChoices {
		to := listFilter{state: f.state, verdict: c}
		verdict.Choices = append(verdict.Choices, tabView{Label: c.label, Href: d.listHref(t, to), Current: c.value == f.verdict.value})
	}
	return []filterView{state, verdict}
}

// listView is a team's list; Cut says that it was cut, "" when it was not.
type listView struct {
	Filters []filterView
	Rows    []findingView
	Cut     string
}

// findingView is one finding. File links to URL, "" for no link.
type findingView struct {
	Headline, Category  string
	Explanation, Attack string
	Evidence, Proof     string
	Masked              bool
	Fix                 fixView
	Verdict             cell
	Reason              string
	Project, Repo       string
	Place, Commit, URL  string
	Age                 cell
	State               cell
	Notes               []string
	PR                  prView
	Reported            string
}

// listOf is the team's list. A finding of a repository the team gave up stays
// in it and says so: the figures above leave it out.
func listOf(ctx context.Context, d Deps, t *config.Team, repos repoList, now time.Time) (listView, error) {
	fs, err := store.ListFindings(ctx, d.DB, store.FindingFilter{Team: t.Slug, States: d.filter.state.keep,
		Verdicts: d.filter.verdict.keep, Limit: ListLimit + 1})
	if err != nil {
		return listView{}, err
	}
	v := listView{Filters: d.filters(t)}
	if len(fs) > ListLimit {
		fs = fs[:ListLimit]
		v.Cut = fmt.Sprintf("Only the newest %d are shown.", ListLimit)
	}
	for _, f := range fs {
		row := d.findingRow(t, f, now)
		if !repos.holds(row.Project, row.Repo) {
			row.Notes = append(row.Notes, teamWording.noteNotListed)
		}
		v.Rows = append(v.Rows, row)
	}
	return v, nil
}

func (d Deps) findingRow(t *config.Team, l store.ListedFinding, now time.Time) findingView {
	f := l.Finding
	at := func(t time.Time) string { return abs(t.In(now.Location())) }
	v := findingView{Headline: oneLine(f.Headline), Category: oneLine(f.Category),
		Explanation: strings.TrimSpace(scan.Clean(f.Explanation)), Attack: strings.TrimSpace(scan.Clean(f.Attack)),
		Project: f.Project, Repo: f.Repo, Commit: shortSHA(l.Seen.CommitID),
		Age: cell{Text: compact(now.Sub(f.CreatedAt)), Title: "first found " + at(f.CreatedAt)}}

	evidence, hidEvidence := report.QuotedLines(f.Evidence, f.HasSecret)
	proof, hidProof := report.QuotedLines(f.Proof, f.HasSecret)
	v.Evidence, v.Proof = strings.Join(evidence, "\n"), strings.Join(proof, "\n")
	v.Masked = hidEvidence || hidProof

	v.Verdict = cell{Text: "Not critical"}
	if l.Verdict == store.FindingCritical {
		v.Verdict = cell{Text: "Critical", Class: "bad"}
	}
	// A critical verdict's reason is always "critical".
	switch r := f.JudgeReason; {
	case r == nil || *r == scan.VerdictCritical:
	case *r == scan.ReasonTeamNotes:
		v.Reason = teamWording.notes
	default:
		v.Reason = reasonText(*r)
	}
	if l.Verdict == store.FindingCritical {
		v.Fix = fixOf(l)
	}

	v.Place = oneLine(f.File) + ":" + strconv.Itoa(l.Seen.Line)
	if l.Seen.EndLine > l.Seen.Line {
		v.Place += "-" + strconv.Itoa(l.Seen.EndLine)
	}
	if d.BrowseURL != nil && l.Seen.CommitID != "" {
		v.URL = d.BrowseURL(t, f.Project, f.Repo, f.File, l.Seen.CommitID, l.Seen.Line)
	}

	switch {
	case l.State == store.StateMuted:
		v.State = cell{Text: "Muted", Class: "off", Title: "marked a false positive in a report PR"}
		if m := l.Mute; m != nil {
			if m.Kind == store.MuteAcceptedRisk {
				v.State.Text, v.State.Title = "Risk accepted", "accepted as a risk in a report PR, not reported again"
			}
			v.Notes = append(v.Notes, "By "+oneLine(m.MutedBy)+", "+ago(m.CreatedAt, now))
			if m.Reason != nil {
				v.Notes = append(v.Notes, strings.TrimSpace(scan.Clean(*m.Reason)))
			}
		}
	case l.State == store.StateResolved:
		v.State = cell{Text: "Resolved", Class: "on", Title: "a later scan found its file or its lines gone"}
		how := "Lines gone"
		if r := f.ResolvedReason; r != nil {
			switch *r {
			case store.ResolvedNotFoundAgain:
				how, v.State.Title = "Not found again", "its file changed, and the scan that read it did not find it again"
			case store.ResolvedJudgeCleared:
				how = "Cleared by the judge"
				v.State.Title = "its file changed, the scan did not find it again, and the judge, shown the code as it is now, no longer holds it"
			}
		}
		if f.ResolvedAt != nil {
			how += ", " + ago(*f.ResolvedAt, now)
			v.State.Title += ", " + at(*f.ResolvedAt)
		}
		v.Notes = append(v.Notes, how)
	case l.Report != nil:
		v.State = cell{Text: "Reported", Class: "run"}
	default:
		v.State = cell{Text: "Not reported", Class: "off"}
		if l.Verdict != store.FindingCritical {
			v.State.Title = "only critical findings are reported"
		}
	}
	if r := l.Report; r != nil && r.PR.PRID != nil {
		v.PR = prView{Text: "PR #" + strconv.Itoa(*r.PR.PRID), URL: t.Forge.PRURL(f.Project, f.Repo, *r.PR.PRID)}
		v.Reported = "reported " + at(r.At) + ", pull request " + r.PR.State
	}
	return v
}

// fixView is a critical finding's patch proposal, zero when none was asked
// for: Code and Text under Caption, or Notes alone saying why there is none.
type fixView struct {
	Caption, Code, Text string
	Notes               []string
}

// fixOf shows the judged row's proposal, as the PR comment does
// (report.FixOf), and why it holds less than one, which the comment leaves out.
// The comment drops a proposal written for another version of the file than the
// one it names; here it stays, without its line numbers: they would be read
// against the place beside it, which is the latest sighting's.
func fixOf(l store.ListedFinding) fixView {
	f := l.Finding
	why := ""
	if r := f.FixReason; r != nil {
		why = fixReasonText(*r)
	}
	rejected := f.FixReason != nil && *f.FixReason == store.FixReasonCommentRejected

	var v fixView
	fix := report.FixOf(f)
	switch fix.Kind {
	case report.FixRotate:
		return fixView{Caption: "How to fix", Text: report.RotateSecretEN}
	case store.FixProposed:
		v = fixView{Caption: fmt.Sprintf("Suggested change, replaces line %d", fix.Line), Code: fix.Code, Text: fix.Hint}
		switch {
		case !l.FixInPlace:
			v.Caption = "Suggested change, written for an earlier version of this file"
			if l.JudgedCommitID != "" {
				v.Caption += " (commit " + shortSHA(l.JudgedCommitID) + ")"
			}
		case fix.EndLine > fix.Line:
			v.Caption = fmt.Sprintf("Suggested change, replaces lines %d–%d", fix.Line, fix.EndLine)
		}
		v.Notes = append(v.Notes, "Proposed by a model, not tested.")
	case store.FixHintOnly:
		v = fixView{Caption: "How to fix", Text: fix.Hint}
		if why != "" && !rejected {
			v.Notes = append(v.Notes, why+".")
		}
	default:
		if f.FixStatus == nil {
			return v
		}
		none := "No suggested change"
		if why != "" {
			none += ": " + why
		}
		return fixView{Notes: []string{none}}
	}
	if rejected {
		v.Notes = append(v.Notes, "Not in the PR comment: the forge refused the comment that carried it.")
	}
	return v
}

// fixReasonText is why a finding has no patch, in words.
func fixReasonText(r string) string {
	if r == scan.FixNoReplacement {
		return "The fix needs more than one place"
	}
	return reasonText(r)
}

// reasonText is a reason of the log vocabulary as the page words it.
func reasonText(r string) string { return capital(strings.ReplaceAll(oneLine(r), "_", " ")) }

// oneLine is untrusted text on one line, cleaned; the template escapes it.
func oneLine(s string) string { return strings.Join(strings.Fields(scan.Clean(s)), " ") }
