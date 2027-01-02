package status

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/store"
)

const (
	// DayLimit is how many scan days a team shows, dayFold how many of them
	// before the older ones are folded away.
	DayLimit = 14
	dayFold  = 7
	// maxCoverCells is the most repositories the coverage shows a cell each
	// for; more are counted in three.
	maxCoverCells = 30
)

// scansView is a team's Scans tab.
type scansView struct {
	// Cover are the coverage cells, CoverSum the sentence below them; both nil
	// without a repository.
	Cover    []coverCell
	CoverSum []span
	// RepoHint says how the repositories are listed.
	RepoHint []span
	Repos    []repoGroup
	DaysHint string
	Days     []dayView
	Older    []dayView
}

// coverCell is a bar with a name and a line below it; Width is the bar's
// length, "" for an empty one.
type coverCell struct {
	Width, Class string
	Name, Text   string
}

// repoGroup is a project's repositories, or all of them with Key "" when the
// team has one project only.
type repoGroup struct {
	Key, Count, Read string
	Counts           []countView
	Repos            []repoView
}

// repoView is a repository's row: Bar and Read are how much of its code was
// read, Next says what happens next.
type repoView struct {
	Project, Repo string
	// TeamNotes: the newest scan had team notes.
	TeamNotes      bool
	Bar            coverCell
	Read           string
	State          cell
	Next           string
	When           cell
	Commit, Branch string
	Counts         []countView
	PR             prView
}

type countView struct {
	N            int
	Label, Class string
	Title        string
}

type prView struct {
	Text, URL string
}

// dayView is one daily run. Why explains the outcome in a few words.
type dayView struct {
	Day, Claimed string
	Outcome      cell
	Why          string
	Budget, Max  int
	Calls        int
	Cost         string
	Unpriced     string
}

// teamRepo is a repository of a team: scanned (Status), or known from the
// team's list alone. Held: repoList.holds it.
type teamRepo struct {
	Project, Repo string
	Status        *store.RepoStatus
	Held          bool
}

// repoList is the team's repositories as its latest run listed them. Not
// loaded, no run has listed them since the start: more than the scanned ones
// may exist.
type repoList struct {
	loaded bool
	refs   []store.RepoRef
	// held is refs by repoKey, nil without a list.
	held map[store.RepoRef]bool
	// unlisted are the projects refs is missing, by the key of repoKey.
	unlisted map[string]bool
}

func (d Deps) repoList(t *config.Team) repoList {
	if d.Repos == nil {
		return repoList{loaded: true}
	}
	refs := d.Repos(t.Slug)
	if refs == nil {
		return repoList{}
	}
	l := repoList{loaded: true, refs: refs, held: map[store.RepoRef]bool{}, unlisted: map[string]bool{}}
	for _, ref := range refs {
		l.held[repoKey(ref.Project, ref.Repo)] = true
	}
	if d.Unlisted != nil {
		for _, project := range d.Unlisted(t.Slug) {
			l.unlisted[repoKey(project, "").Project] = true
		}
	}
	return l
}

// holds is the store.RepoFilter of the figures: the repositories the team has
// now. Where nobody knows which it gave up, without a list or in a project the
// list is missing, all count: an open critical finding must not vanish because
// the forge failed.
func (l repoList) holds(project, repo string) bool {
	k := repoKey(project, repo)
	return l.held == nil || l.held[k] || l.unlisted[k.Project]
}

// repos are the team's repositories, scanned or on the list, by project key,
// then name.
func (d Deps) repos(ctx context.Context, t *config.Team, list repoList) ([]teamRepo, error) {
	scanned, err := store.RepoStatuses(ctx, d.DB, t.Slug)
	if err != nil {
		return nil, err
	}
	var repos []teamRepo
	known := map[store.RepoRef]bool{}
	for i, rs := range scanned {
		known[repoKey(rs.Project, rs.Repo)] = true
		repos = append(repos, teamRepo{Project: rs.Project, Repo: rs.Repo, Status: &scanned[i], Held: list.holds(rs.Project, rs.Repo)})
	}
	for _, ref := range list.refs {
		if k := repoKey(ref.Project, ref.Repo); !known[k] {
			known[k] = true
			repos = append(repos, teamRepo{Project: ref.Project, Repo: ref.Repo, Held: true})
		}
	}
	slices.SortStableFunc(repos, func(a, b teamRepo) int {
		ka, kb := repoKey(a.Project, a.Repo), repoKey(b.Project, b.Repo)
		return cmp.Or(cmp.Compare(ka.Project, kb.Project), cmp.Compare(ka.Repo, kb.Repo))
	})
	return repos, nil
}

// heldOf are the repositories the figures cover: one the team gave up keeps
// its row, but its scan will never go on and would hold the coverage down for
// good.
func heldOf(repos []teamRepo) []teamRepo {
	var out []teamRepo
	for _, r := range repos {
		if r.Held {
			out = append(out, r)
		}
	}
	return out
}

// repoKey is a repo as compared: project key upper case, slug lower case,
// as the forge compares both.
func repoKey(project, repo string) store.RepoRef {
	return store.RepoRef{Project: strings.ToUpper(project), Repo: strings.ToLower(repo)}
}

func scansOf(ctx context.Context, d Deps, t *config.Team, now time.Time) (scansView, []span, error) {
	days, err := store.TeamDays(ctx, d.DB, t.Slug, DayLimit)
	if err != nil {
		return scansView{}, nil, err
	}
	list := d.repoList(t)
	repos, err := d.repos(ctx, t, list)
	if err != nil {
		return scansView{}, nil, err
	}
	open, err := store.OpenCritical(ctx, d.DB, t.Slug, list.holds)
	if err != nil {
		return scansView{}, nil, err
	}
	live, w := live(t, days), teamWording

	v := scansView{}
	held := heldOf(repos)
	reads := make([]reading, len(held))
	for i, r := range held {
		reads[i] = readingOf(r)
	}
	v.Cover, v.CoverSum = coverage(held, reads, live)
	v.Repos, v.RepoHint = groups(repos, t, w, live, now)
	if !list.loaded {
		v.RepoHint = append(v.RepoHint, plain("%s", w.unlisted))
	}
	for i, day := range days {
		row := dayRow(day, live && i == 0, now)
		row.Max = d.Scan.MaxCallsPerDay
		if i < dayFold {
			v.Days = append(v.Days, row)
		} else {
			v.Older = append(v.Older, row)
		}
	}
	l := d.limits()
	v.DaysHint = w.daily + fmt.Sprintf("%s, %s or %s.", l[0], l[1], l[2])
	if !t.SecurityScan {
		v.DaysHint = w.off
	}
	return v, append(coverLede(reads), criticalLede(open, w)...), nil
}

// --- coverage -----------------------------------------------------------------

// reading is how much of a repository has been read as of its newest scan: Done
// of Total files, those skipped as unreadable and those left out as read before
// among them. Total is 0 while the size is not known: never scanned, or too
// large to clone.
type reading struct {
	Done, Total int
	// Client are the client files no scan reads, in neither of the two.
	Client int
	// Empty: scanned to the end without a file to read.
	Empty, Running bool
}

func readingOf(r teamRepo) reading {
	if r.Status == nil {
		return reading{}
	}
	s := r.Status.LastScan
	total := s.FilesUnchanged + s.FilesTotal
	return reading{Done: s.FilesUnchanged + s.FilesScanned + s.FilesSkipped, Total: total, Client: s.FilesClientUnread,
		Empty: total == 0 && s.Status == store.ScanCompleted, Running: s.Status == store.ScanRunning}
}

func (r reading) full() bool { return r.Empty || r.Total > 0 && r.Done >= r.Total }
func (r reading) part() bool { return !r.full() && r.Total > 0 && r.Done > 0 }

// percent rounds down, so that only what is read in full reads 100%.
func (r reading) percent() string {
	return strconv.Itoa(max(1, 100*r.Done/r.Total)) + "%"
}

func (r reading) bar() coverCell {
	c := coverCell{}
	switch {
	case r.full():
		c.Width, c.Class = "100%", "full"
	case r.part():
		c.Width = width(r.Done, r.Total)
	}
	if r.Running {
		c.Class = "run"
	}
	return c
}

// files is the reading as the text beside its bar, with the client files left
// out of it: "All" is all a scan means to read.
func (r reading) files() string {
	if r.Client == 0 {
		return r.figure()
	}
	return fmt.Sprintf("%s, %s client %s left out", r.figure(), thousands(r.Client), plural(r.Client, "file", "files"))
}

func (r reading) figure() string {
	switch {
	case r.Empty:
		return "No file to read"
	case r.full():
		return "All " + thousands(r.Total) + " " + plural(r.Total, "file", "files")
	case r.part():
		return fmt.Sprintf("%s of %s files, %s", thousands(r.Done), thousands(r.Total), r.percent())
	}
	return "Nothing read yet"
}

// coverage is a cell per repository, or past maxCoverCells three counts, and
// the sentence that sums them up.
func coverage(repos []teamRepo, reads []reading, live bool) ([]coverCell, []span) {
	if len(repos) == 0 {
		return nil, nil
	}
	full, part, none := tally(reads)
	var cells []coverCell
	if n := len(repos); n > maxCoverCells {
		for _, c := range []struct {
			n           int
			class, text string
		}{{full, "full", "Read in full"}, {part, "", "Read in part"}, {none, "", "Not read"}} {
			cells = append(cells, coverCell{Width: width(c.n, n), Class: c.class, Text: c.text,
				Name: fmt.Sprintf("%d %s", c.n, plural(c.n, "repository", "repositories"))})
		}
	} else {
		for i, r := range repos {
			c := reads[i].bar()
			c.Name, c.Text = r.Repo, "Not read"
			switch {
			case reads[i].full():
				c.Text = "All read"
			case reads[i].part():
				c.Text = reads[i].percent()
			}
			if live && reads[i].Running {
				c.Text += ", reading now"
			}
			cells = append(cells, c)
		}
	}

	done, total, sized := 0, 0, 0
	for _, r := range reads {
		done, total = done+r.Done, total+r.Total
		if r.Total > 0 || r.Empty {
			sized++
		}
	}
	unknown := len(repos) - sized
	if sized == 0 {
		return cells, []span{plain("No repository has been read yet, so their size is not known.")}
	}
	sum := []span{strong("%s of %s", thousands(done), thousands(total)), plain(" files read in the %s scanned so far.",
		plural(sized, "one repository", words(sized)+" repositories"))}
	if unknown > 0 {
		sum = append(sum, plain(" The size of the other %s is not known yet.", words(unknown)))
	}
	return cells, sum
}

// tally counts the readings: in full, in part, not at all.
func tally(reads []reading) (full, part, none int) {
	for _, r := range reads {
		switch {
		case r.full():
			full++
		case r.part():
			part++
		default:
			none++
		}
	}
	return full, part, none
}

// coverLede is the coverage in a sentence, nil without a repository.
func coverLede(reads []reading) []span {
	n := len(reads)
	if n == 0 {
		return nil
	}
	full, part, none := tally(reads)
	if full == n {
		return []span{strong("All %d", n), plain(" %s read in full. ", plural(n, "repository is", "repositories are"))}
	}
	out := []span{strong("%d of %d", full, n), plain(" %s %s read in full", plural(n, "repository", "repositories"),
		plural(full, "is", "are"))}
	if part > 0 {
		out = append(out, plain(", %d in part", part))
	}
	if none > 0 {
		out = append(out, plain(", %d not at all", none))
	}
	return append(out, plain(". "))
}

// --- repositories ---------------------------------------------------------------

// groups are the repositories' rows by project, and the hint above them; one
// project needs no row of its own, the hint names it. A project's sums are over
// the repositories the team holds (heldOf).
func groups(repos []teamRepo, t *config.Team, w wording, live bool, now time.Time) ([]repoGroup, []span) {
	if len(repos) == 0 {
		return nil, nil
	}
	var out []repoGroup
	var in [][]reading
	var by []map[string]int
	last := ""
	for i, r := range repos {
		if k := repoKey(r.Project, "").Project; i == 0 || k != last {
			out, in, by, last = append(out, repoGroup{Key: r.Project}), append(in, nil), append(by, map[string]int{}), k
		}
		g := len(out) - 1
		read := readingOf(r)
		out[g].Repos = append(out[g].Repos, repoRow(r, read, t, w, live, now))
		if !r.Held {
			continue
		}
		in[g] = append(in[g], read)
		if r.Status != nil {
			for status, n := range r.Status.Open {
				by[g][status] += n
			}
		}
	}
	const rest = " Newest scan of each, and the findings open now, whichever scan found them."
	if len(out) == 1 {
		key := out[0].Key
		out[0].Key = ""
		return out, []span{plain("All in %s ", t.Forge.ProjectNoun()), {Text: key, Class: classCode}, plain(".%s", rest)}
	}
	for g := range out {
		n := len(in[g])
		out[g].Count = fmt.Sprintf("%d %s", n, plural(n, "repository", "repositories"))
		if left := len(out[g].Repos) - n; left > 0 {
			out[g].Count += fmt.Sprintf(", %d not in the latest list", left)
		}
		if n > 0 {
			out[g].Read, out[g].Counts = sumOf(in[g]), counts(by[g])
		}
	}
	return out, []span{plain("By %s.%s", t.Forge.ProjectNoun(), rest)}
}

// sumOf is the files read in all of a project's repositories. "All" only when
// each was read in full: one never scanned has files nobody counted.
func sumOf(reads []reading) string {
	var sum reading
	for _, r := range reads {
		sum.Done, sum.Total, sum.Client = sum.Done+r.Done, sum.Total+r.Total, sum.Client+r.Client
	}
	full, _, _ := tally(reads)
	if sum.full() && full < len(reads) {
		return fmt.Sprintf("%s of %s known files", thousands(sum.Done), thousands(sum.Total))
	}
	sum.Empty = sum.Total == 0 && full == len(reads)
	return sum.files()
}

func repoRow(r teamRepo, read reading, t *config.Team, w wording, live bool, now time.Time) repoView {
	v := repoView{Project: r.Project, Repo: r.Repo, Bar: read.bar(), Read: read.files()}
	v.State, v.Next = repoState(r, w, t.SecurityScan, live)
	if r.Status == nil {
		return v
	}
	s := r.Status.LastScan
	v.TeamNotes = s.TeamNotes
	at := s.UpdatedAt
	if s.FinishedAt != nil {
		at = *s.FinishedAt
	}
	v.When = cell{Text: when(at, now), Title: abs(at.In(now.Location()))}
	v.Commit, v.Branch = shortSHA(s.CommitID), s.Branch
	v.Counts = counts(r.Status.Open)
	if p := r.Status.LivePR; p != nil {
		v.PR = prView{Text: "Opening"}
		if p.PRID != nil {
			v.PR = prView{Text: "PR #" + strconv.Itoa(*p.PRID), URL: t.Forge.PRURL(r.Project, r.Repo, *p.PRID)}
		}
	}
	return v
}

// repoState is the state of a repository's newest scan and what happens next,
// as run.dayWork decides it. scanning: the team's daily scan is on; live: its
// run is going on.
func repoState(r teamRepo, w wording, scanning, live bool) (state cell, next string) {
	if r.Status == nil {
		if !scanning {
			return cell{Text: "Not scanned yet", Class: "off"}, "Waits until scanning is on"
		}
		return cell{Text: "Not scanned yet", Class: "off"}, "Waiting for its turn"
	}
	s := r.Status.LastScan
	reason := ""
	if s.EndReason != nil {
		reason = *s.EndReason
	}
	// why explains the state, then is what a later run does.
	var why, then string
	switch s.Status {
	case store.ScanRunning:
		state = cell{Text: "Running", Class: "run"}
		switch {
		case !scanning:
			why = "on hold while scanning is off"
		case live:
			why = "being read now, stays on this commit"
		default:
			why = "continues with the next run, on this commit"
		}
		if n := s.FailedAttempts; n > 0 {
			why += plural(n, "; the last attempt failed", fmt.Sprintf("; the last %d attempts failed", n))
		}
		return state, capital(why)
	case store.ScanCompleted:
		state = cell{Text: "Completed", Class: "on"}
		then = "scanned again after a new commit"
		if r.Status.LivePR != nil {
			then = "scanned again after a new commit, once the report PR is closed"
		}
		if reason == store.EndChunkLimit {
			unread := max(0, s.FilesTotal-s.FilesScanned-s.FilesSkipped)
			state = cell{Text: "Chunk limit", Class: "warn", Title: "completed at the most chunks one scan reads"}
			why = fmt.Sprintf("completed early, %s %s still unread", thousands(unread), plural(unread, "file", "files"))
			then = "the next scan goes on with them"
			if r.Status.LivePR != nil {
				then += ", once the report PR is closed"
			}
		}
	case store.ScanAbandoned:
		state = cell{Text: "Abandoned", Class: "bad"}
		switch reason {
		case store.EndHeadMoved:
			why = "its commit is gone, a scan of the newer one took over"
		case store.EndTooManyFailures:
			why, then = "too many failures in a row", "starts over when its turn comes"
		case store.EndRepoGone:
			return state, w.noLonger
		case store.EndBranchGone:
			why, then = "the scanned branch is gone", "starts over on the default branch"
		default:
			why = reason
		}
	case store.ScanTooLarge:
		state = cell{Text: "Too large", Class: "warn"}
		why, then = "over the clone size limit", "tried again after a new commit"
	default:
		return cell{Text: capital(s.Status)}, ""
	}
	switch {
	case !scanning:
		then = ""
	case !r.Held:
		then = w.notListed
	}
	return state, capital(strings.Join(slices.DeleteFunc([]string{why, then}, func(s string) bool { return s == "" }), "; "))
}

// statusCounts are the finding states as shown, in order.
var statusCounts = []struct{ status, label, class, title string }{
	{store.FindingCritical, "critical", "crit", "judged critical"},
	{store.FindingNotCritical, "not critical", "", "judged real but not critical"},
	{store.FindingUnjudged, "unjudged", "", "kept, waiting for the judge"},
	{store.FindingJudgedDropped, "dropped", "mute", "dropped by the judge"},
	{store.FindingRepeat, "repeat", "mute", "seen before, inherits the earlier verdict"},
	{store.FindingDroppedValidation, "invalid", "mute", "dropped in validation (evidence not found, secret in text, ...)"},
	{store.FindingMuted, "muted", "mute", "marked a false positive or an accepted risk in a report PR"},
}

// counts are the non-zero finding counts.
func counts(by map[string]int) []countView {
	var out []countView
	for _, s := range statusCounts {
		if n := by[s.status]; n > 0 {
			out = append(out, countView{N: n, Label: s.label, Class: s.class, Title: s.title})
		}
	}
	return out
}

// --- daily runs -----------------------------------------------------------------

// dayRow is a scan day; live: it is the run going on.
func dayRow(d store.DayStatus, live bool, now time.Time) dayView {
	v := dayView{Day: shortDay(d.Day), Budget: d.BudgetCalls, Calls: d.Calls,
		Claimed: "started " + abs(d.ClaimedAt.In(now.Location()))}
	if d.Day == now.Format(time.DateOnly) {
		v.Day = "Today"
	}
	if d.FinishedAt != nil {
		v.Claimed += ", finished " + abs(d.FinishedAt.In(now.Location()))
	}
	v.Outcome, v.Why = outcome(d, live)
	v.Cost, v.Unpriced = priced(d.CostNanoUSD, d.Calls, d.UnpricedCalls)
	return v
}

// outcome is how a scan day ended and why, in the runner's terms
// (run.dayWork). It names no limit's figure: only today's limits are known,
// not the ones the day ran under.
func outcome(d store.DayStatus, live bool) (cell, string) {
	if d.Outcome == nil {
		switch {
		case d.FinishedAt != nil:
			return cell{Text: "Finished"}, ""
		case live:
			return cell{Text: "In progress", Class: "run"}, "Scanning now"
		}
		return cell{Text: "Interrupted", Class: "warn"}, "Cut off by a shutdown"
	}
	switch *d.Outcome {
	case store.DayBudgetSpent:
		return cell{Text: "Budget spent"}, "Every budget call of the day was used"
	case store.DayRepoLimit:
		return cell{Text: "Repo limit"}, "The day's repositories were done, calls left over"
	case store.DayCostLimit:
		return cell{Text: "Cost limit"}, "The day's spend reached the limit, calls left over"
	case store.DayNothingToScan:
		return cell{Text: "Nothing to scan"}, "No repository was left to scan, calls left over"
	case store.DayFailed:
		return cell{Text: "Failed", Class: "bad"}, "An error ended the run; the log says which"
	case store.DayModelFailed:
		return cell{Text: "Model failed", Class: "bad"}, "A model call failed and ended the run; the log says why"
	case store.DayForgeFailed:
		return cell{Text: "Forge failed", Class: "bad"}, "The server of the repository being read failed; the next run tries it again"
	case store.DayInterrupted:
		return cell{Text: "Interrupted", Class: "warn"}, "Cut off by a shutdown; an unfinished scan went on with the next run"
	}
	return cell{Text: capital(strings.ReplaceAll(*d.Outcome, "_", " "))}, ""
}
