package status

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/store"
)

// overviewView is the start page: a row per team, the disabled ones last.
type overviewView struct {
	frame
	Teams []teamRow
}

// teamRow is a team on the overview. Href is "" for a disabled one, which has
// a Reason instead; Used and Repos are "" where there is nothing to count.
type teamRow struct {
	Slug, Href, Reason string
	Scanning           cell
	// Today is today's run as a pill, plain text when Class is classNone.
	Today cell
	Used  string
	Max   int
	// Critical is the number of open critical findings, Where the report PRs
	// they wait in, LeftOut the ones in repositories off the team's list, ""
	// for none.
	Critical         int
	Where, LeftOut   string
	Repos, ReposNote string
	// overrun (Deps.overrun) is for the page's next run, not the row.
	overrun bool
}

// classNone marks a cell with nothing to show but its muted text.
const classNone = "na"

func (d Deps) overview(w http.ResponseWriter, r *http.Request) {
	now := d.Now()
	v := overviewView{frame: d.baseFrame()}
	var open store.OpenCriticalFigures
	scanning := 0
	var late []string
	for _, t := range d.Teams {
		row, critical, err := d.teamRow(r, t, now)
		if err != nil {
			httpx.ServerError(w, r, err, "status unavailable")
			return
		}
		v.Teams = append(v.Teams, row)
		open.N, open.InPRs, open.PRs = open.N+critical.N, open.InPRs+critical.InPRs, open.PRs+critical.PRs
		open.LeftOut, open.LeftOutRepos = open.LeftOut+critical.LeftOut, open.LeftOutRepos+critical.LeftOutRepos
		if t.SecurityScan {
			scanning++
		}
		if row.overrun {
			late = append(late, t.Slug)
		}
	}
	for _, slug := range slices.Sorted(maps.Keys(d.Disabled)) {
		v.Teams = append(v.Teams, teamRow{Slug: slug, Reason: d.Disabled[slug],
			Scanning: cell{Text: "Disabled", Class: "bad"}, Today: cell{Text: "None", Class: classNone}})
	}
	v.Tabs = d.nav(nil, "")
	v.Headline = overviewHeadline(scanning, len(v.Teams))
	if len(d.Teams) > 0 {
		v.Lede = criticalLede(open, d.wording(), true)
	}
	if n := len(d.Disabled); n > 0 {
		v.Lede = append(v.Lede, plain(" %s %s disabled, the reason is in the table.", capital(words(n)), plural(n, "team is", "teams are")))
	}
	v.Next = d.nextOfAll(scanning, late, now)
	v.Note = d.note(now, true, true)
	render(w, r, "overview.html", v)
}

func overviewHeadline(scanning, teams int) string {
	switch {
	case teams == 0:
		return "No teams yet"
	case scanning == 0:
		return "No team scans today"
	case scanning == teams && teams > 1:
		return fmt.Sprintf("All %d teams scan today", teams)
	}
	return fmt.Sprintf("%d of %d %s today", scanning, teams, plural(teams, "team scans", "teams scan"))
}

func (d Deps) teamRow(r *http.Request, t *config.Team, now time.Time) (teamRow, store.OpenCriticalFigures, error) {
	ctx := r.Context()
	v := teamRow{Slug: t.Slug, Href: d.href(t, "./", nil, ""), Scanning: scanningPill(t), Max: d.Scan.MaxCallsPerDay}
	list := d.repoList(t)
	open, err := store.OpenCritical(ctx, d.DB, t.Slug, list.holds)
	if err != nil {
		return teamRow{}, open, err
	}
	v.Critical = open.N
	if n := open.LeftOut; n > 0 {
		more := ""
		if open.N > 0 {
			more = " more"
		}
		v.LeftOut = fmt.Sprintf("%d%s in %d %s not in the latest list", n, more, open.LeftOutRepos,
			plural(open.LeftOutRepos, "repository", "repositories"))
	}
	switch open.InPRs {
	case open.N:
		v.Where = fmt.Sprintf("in %d report %s", open.PRs, plural(open.PRs, "PR", "PRs"))
	case 0:
		v.Where = "in no report PR"
	default:
		v.Where = fmt.Sprintf("open, %d in %d report %s", open.InPRs, open.PRs, plural(open.PRs, "PR", "PRs"))
	}
	days, err := store.TeamDays(ctx, d.DB, t.Slug, 1)
	if err != nil {
		return teamRow{}, open, err
	}
	v.overrun = d.overrun(t, days, now)
	v.Today = cell{Text: "None", Class: classNone}
	if day, ok := d.todaysRun(t, days, now); ok {
		v.Today, _ = outcome(day, live(t, days))
		v.Used = strconv.Itoa(day.BudgetCalls)
	} else if _, next := scanDays(d.Scan, now); t.SecurityScan && sameDay(next, now) {
		v.Today.Text = "Not started yet"
	}
	repos, err := d.repos(ctx, t, list)
	if err != nil {
		return teamRow{}, open, err
	}
	switch {
	case list.loaded:
		v.Repos = strconv.Itoa(len(heldOf(repos)))
	case len(repos) > 0:
		// How many the team holds is not known before a run listed them.
		v.Repos, v.ReposNote = strconv.Itoa(len(repos)), "scanned"
	default:
		v.ReposNote = "Not listed yet"
	}
	return v, open, nil
}

// todaysRun is the newest scan day when it is today's, or an earlier one still
// going.
func (d Deps) todaysRun(t *config.Team, days []store.DayStatus, now time.Time) (store.DayStatus, bool) {
	if len(days) == 0 {
		return store.DayStatus{}, false
	}
	current, _ := scanDays(d.Scan, now)
	day := days[0]
	return day, day.Day == now.Format(time.DateOnly) || live(t, days) || day.Day == current && day.FinishedAt == nil
}

// live reports whether the team's run is going on: it scans, and the newest of
// days is open, whatever its date. The runner stops no run when the next scan
// day starts, and closes the days a shutdown left open before it claims
// another (run.Runner.RunDay). A team switched off has no loop: what it left
// open, nothing works on.
func live(t *config.Team, days []store.DayStatus) bool {
	return t.SecurityScan && len(days) > 0 && days[0].FinishedAt == nil
}

// overrun reports whether the team's run going on is of an earlier scan day
// than now's. The runner claims now's as soon as it returns
// (run.Runner.teamLoop: the wait for a start gone by is none).
func (d Deps) overrun(t *config.Team, days []store.DayStatus, now time.Time) bool {
	current, _ := scanDays(d.Scan, now)
	return live(t, days) && days[0].Day < current
}

// afterRun is the next run of a team in overrun, "when <which> ends".
func (d Deps) afterRun(which string, now time.Time) cell {
	current, _ := scanDays(d.Scan, now)
	return cell{Text: "when " + which + " ends", Title: "the run of " + shortDay(current) + " waits until then"}
}

// nextRun is the team's next run, zero when none will start.
func (d Deps) nextRun(ctx context.Context, t *config.Team, now time.Time) (cell, error) {
	if !t.SecurityScan {
		return cell{}, nil
	}
	days, err := store.TeamDays(ctx, d.DB, t.Slug, 1)
	if err != nil {
		return cell{}, err
	}
	if d.overrun(t, days, now) {
		return d.afterRun("this one", now), nil
	}
	return nextDay(d.Scan, now), nil
}

// nextOfAll is the next run of any of the scanning teams, late the ones of
// them in overrun: theirs come first, the others' at the next start.
func (d Deps) nextOfAll(scanning int, late []string, now time.Time) cell {
	if scanning == 0 {
		return cell{}
	}
	next := nextDay(d.Scan, now)
	if len(late) == 0 {
		return next
	}
	which := "the run of " + late[0]
	if n := len(late); n > 1 {
		which = "one of the " + words(n) + " runs going on"
	}
	after := d.afterRun(which, now)
	if n := scanning - len(late); n > 0 {
		after.Text += plural(n, ", the other team's ", ", the other teams' ") + next.Text
	}
	return after
}
