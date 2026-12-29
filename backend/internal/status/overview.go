package status

import (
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
	// they wait in.
	Critical         int
	Where            string
	Repos, ReposNote string
}

// classNone marks a cell with nothing to show but its muted text.
const classNone = "na"

func (d Deps) overview(w http.ResponseWriter, r *http.Request) {
	now := d.Now()
	v := overviewView{frame: d.baseFrame()}
	var open store.OpenCriticalFigures
	scanning := 0
	for _, t := range d.Teams {
		row, critical, err := d.teamRow(r, t, now)
		if err != nil {
			httpx.ServerError(w, r, err, "status unavailable")
			return
		}
		v.Teams = append(v.Teams, row)
		open.N, open.InPRs, open.PRs = open.N+critical.N, open.InPRs+critical.InPRs, open.PRs+critical.PRs
		if t.SecurityScan {
			scanning++
		}
	}
	for _, slug := range slices.Sorted(maps.Keys(d.Disabled)) {
		v.Teams = append(v.Teams, teamRow{Slug: slug, Reason: d.Disabled[slug],
			Scanning: cell{Text: "Disabled", Class: "bad"}, Today: cell{Text: "None", Class: classNone}})
	}
	v.Headline = overviewHeadline(scanning, len(v.Teams))
	if len(d.Teams) > 0 {
		v.Lede = criticalLede(open)
	}
	if n := len(d.Disabled); n > 0 {
		v.Lede = append(v.Lede, plain(" %s %s disabled, the reason is in the table.", capital(words(n)), plural(n, "team is", "teams are")))
	}
	if scanning > 0 {
		v.Next = nextDay(d.Scan, now)
	}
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
	v := teamRow{Slug: t.Slug, Href: teamHref("./", t.Slug), Scanning: scanningPill(t), Max: d.Scan.MaxCallsPerDay}
	open, err := store.OpenCritical(ctx, d.DB, t.Slug)
	if err != nil {
		return teamRow{}, open, err
	}
	v.Critical = open.N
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
	v.Today = cell{Text: "None", Class: classNone}
	if day, ok := d.todaysRun(days, now); ok {
		v.Today, _ = outcome(day, d.live(t, days, now))
		v.Used = strconv.Itoa(day.BudgetCalls)
	} else if _, next := scanDays(d.Scan, now); t.SecurityScan && sameDay(next, now) {
		v.Today.Text = "Not started yet"
	}
	repos, listed, err := d.repos(ctx, t)
	if err != nil {
		return teamRow{}, open, err
	}
	switch {
	case listed:
		v.Repos = strconv.Itoa(len(repos))
	case len(repos) > 0:
		// How many the team holds is not known before a run listed them.
		v.Repos, v.ReposNote = strconv.Itoa(len(repos)), "scanned"
	default:
		v.ReposNote = "Not listed yet"
	}
	return v, open, nil
}

// todaysRun is the newest scan day when it is today's, or yesterday's still
// going past midnight.
func (d Deps) todaysRun(days []store.DayStatus, now time.Time) (store.DayStatus, bool) {
	if len(days) == 0 {
		return store.DayStatus{}, false
	}
	current, _ := scanDays(d.Scan, now)
	day := days[0]
	return day, day.Day == now.Format(time.DateOnly) || day.Day == current && day.FinishedAt == nil
}

// live reports whether the team's run is going on: the current scan day, the
// newest of days, is open. An older open day, or one of a team switched off
// since, is what a shutdown left behind; nothing works on it.
func (d Deps) live(t *config.Team, days []store.DayStatus, now time.Time) bool {
	current, _ := scanDays(d.Scan, now)
	return t.SecurityScan && len(days) > 0 && days[0].Day == current && days[0].FinishedAt == nil
}
