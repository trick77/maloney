package store

import (
	"database/sql"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
)

// judged stores an ended scan of team a's P/r at commit with one finding,
// quoting the evidence, per status; returns the scan and the rows' ids.
func judged(t *testing.T, db *sql.DB, commit string, at time.Time, statuses map[string]string) (int64, map[string]int64) {
	t.Helper()
	ctx := t.Context()
	scanID, err := InsertScan(ctx, db, newScan("a", "r", commit), at)
	if err != nil {
		t.Fatal(err)
	}
	site := FindingSite{ScanID: scanID, TeamSlug: "a", Project: "P", Repo: "r", Day: at.Format(time.DateOnly)}
	ids := map[string]int64{}
	for evidence, status := range statuses {
		got, err := InsertAnswer(ctx, db, site, scan.Answer{Kept: []scan.Finding{idor("injection", 3, evidence)}})
		if err != nil {
			t.Fatal(err)
		}
		ids[evidence] = got.Kept[0]
		if status == FindingUnjudged {
			continue
		}
		if err := SetVerdicts(ctx, db, []Verdict{{FindingID: got.Kept[0], Status: status, Reason: "r"}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := EndScan(ctx, db, scanID, ScanCompleted, "", at); err != nil {
		t.Fatal(err)
	}
	return scanID, ids
}

// row is one finding of team a's api/orders.go in P/r.
func row(t *testing.T, db *sql.DB, id int64) Finding {
	t.Helper()
	fs, err := FileFindings(t.Context(), db, "a", "P", "r", "api/orders.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if f.ID == id {
			return f
		}
	}
	t.Fatalf("finding %d not found", id)
	return Finding{}
}

// The findings list has one entry per judged flaw, newest first, each with
// its state, verdict, place last seen, last report and mute, whichever of its
// rows carry them.
func TestListFindings(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	first, ids := judged(t, db, "c1", t0, map[string]string{"open": FindingCritical, "fixed": FindingCritical,
		"minor": FindingNotCritical, "muted": FindingCritical, "none": FindingJudgedDropped, "new": FindingUnjudged})
	pr, err := InsertPR(ctx, db, newPR("a"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetPROpened(ctx, db, pr, 17, t0); err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"open", "fixed", "muted"} {
		if err := MarkReported(ctx, db, ids[name], pr, int64(500+i), t0); err != nil {
			t.Fatal(err)
		}
	}
	if err := SetPRState(ctx, db, pr, PRDeclined, t0); err != nil {
		t.Fatal(err)
	}
	// The open one found again, posted for the repeat; the muted one too, and
	// muted there: its judged row stays critical.
	seen := repeatIn(t, db, "c2", ids["open"], 21, "open")
	mutedAgain := repeatIn(t, db, "c3", ids["muted"], 22, "muted")
	pr2, err := InsertPR(ctx, db, newPR("a"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetPROpened(ctx, db, pr2, 18, t0); err != nil {
		t.Fatal(err)
	}
	for i, id := range []int64{seen, mutedAgain} {
		if err := MarkReported(ctx, db, id, pr2, int64(600+i), t0.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := InsertMute(ctx, db, mutedAgain, 18, 7, "alice", MuteFalsePositive, "checked by the proxy", t0); err != nil {
		t.Fatal(err)
	}
	next := newScan("a", "r", "c4")
	next.Fixed = []int64{ids["fixed"]}
	fourth, err := InsertScan(ctx, db, next, t0.Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// Muted on arrival: the muted flaw once more, no entry of its own.
	if _, err := CommitChunk(ctx, db, ChunkWrite{
		Site: FindingSite{ScanID: fourth, TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-15"},
		Call: CallOf(CallSite{TeamSlug: "a", Project: "P", Repo: "r", ScanID: &fourth, Day: "2026-12-15", Kind: CallScan},
			llm.OutcomeOK, llm.CallCost{}),
		Answer: scan.Answer{Kept: []scan.Finding{idor("injection", 22, "muted")}}, Marks: AnswerMarks{Muted: []int{0}},
	}, t0); err != nil {
		t.Fatal(err)
	}

	list := func(f FindingFilter) map[int64]ListedFinding {
		t.Helper()
		f.Team = "a"
		got, err := ListFindings(ctx, db, f)
		if err != nil {
			t.Fatal(err)
		}
		out := map[int64]ListedFinding{}
		for i, l := range got {
			if i > 0 && l.Finding.ID >= got[i-1].Finding.ID {
				t.Errorf("finding %d after %d: want the newest first", l.Finding.ID, got[i-1].Finding.ID)
			}
			out[l.Finding.ID] = l
		}
		return out
	}
	all := list(FindingFilter{})
	if len(all) != 4 {
		t.Fatalf("listed = %+v, want the four judged flaws", all)
	}
	for name, want := range map[string]struct {
		state, verdict, commit string
		line                   int
		pr                     int
		comment                int64
	}{
		"open":  {StateOpen, FindingCritical, "c2", 21, 18, 600},
		"fixed": {StateResolved, FindingCritical, "c1", 3, 17, 501},
		"minor": {StateOpen, FindingNotCritical, "c1", 3, 0, 0},
		"muted": {StateMuted, FindingCritical, "c3", 22, 18, 601},
	} {
		l := all[ids[name]]
		if l.State != want.state || l.Verdict != want.verdict || l.Seen.CommitID != want.commit || l.Seen.Line != want.line ||
			l.Finding.ScanID != first || l.Finding.JudgeReason == nil {
			t.Errorf("%s = %+v, want %+v", name, l, want)
		}
		if (l.Report != nil) != (want.pr != 0) ||
			l.Report != nil && (*l.Report.PR.PRID != want.pr || l.Report.CommentID != want.comment || l.Report.At.IsZero()) {
			t.Errorf("%s reported in %+v, want PR %d, comment %d", name, l.Report, want.pr, want.comment)
		}
		if (l.Mute != nil) != (want.state == StateMuted) {
			t.Errorf("%s mute = %+v", name, l.Mute)
		}
	}
	if m := all[ids["muted"]].Mute; m == nil || m.MutedBy != "alice" || m.Reason == nil || *m.Reason != "checked by the proxy" {
		t.Errorf("mute = %+v, want alice's with its reason", m)
	}
	if f := all[ids["fixed"]].Finding; f.ResolvedScanID == nil || *f.ResolvedScanID != fourth {
		t.Errorf("fixed = %+v, want resolved by scan %d", f, fourth)
	}

	for _, c := range []struct {
		what   string
		filter FindingFilter
		want   []string
	}{
		{"open", FindingFilter{States: []string{StateOpen}}, []string{"open", "minor"}},
		{"open or fixed, critical", FindingFilter{States: []string{StateOpen, StateResolved},
			Verdicts: []string{FindingCritical}}, []string{"open", "fixed"}},
		{"critical", FindingFilter{Verdicts: []string{FindingCritical}}, []string{"open", "fixed", "muted"}},
		{"the repo", FindingFilter{Project: "P", Repo: "r"}, []string{"open", "fixed", "minor", "muted"}},
		{"another repo", FindingFilter{Project: "P", Repo: "q"}, nil},
	} {
		got := list(c.filter)
		if len(got) != len(c.want) {
			t.Errorf("%s: %d listed, want %v", c.what, len(got), c.want)
		}
		for _, name := range c.want {
			if _, ok := got[ids[name]]; !ok {
				t.Errorf("%s: %s is missing", c.what, name)
			}
		}
	}
	newest := slices.Max([]int64{ids["open"], ids["fixed"], ids["minor"], ids["muted"]})
	if got := list(FindingFilter{Limit: 1}); len(got) != 1 || got[newest].Finding.ID != newest {
		t.Errorf("limit 1 = %+v, want finding %d", got, newest)
	}
	if got, err := ListFindings(ctx, db, FindingFilter{Team: "b"}); err != nil || len(got) != 0 {
		t.Errorf("another team's = %+v, %v", got, err)
	}
}

// Muted, by the reply on the judged row itself: the verdict it had is kept in
// the list.
func TestListFindingsMutedRow(t *testing.T) {
	db := openTestDB(t)
	_, ids := judged(t, db, "c1", t0, map[string]string{"x": FindingCritical})
	if _, _, err := InsertMute(t.Context(), db, ids["x"], 17, 7, "alice", MuteFalsePositive, "", t0); err != nil {
		t.Fatal(err)
	}
	got, err := ListFindings(t.Context(), db, FindingFilter{Team: "a", Verdicts: []string{FindingCritical}})
	if err != nil || len(got) != 1 || got[0].State != StateMuted || got[0].Mute == nil || got[0].Mute.Reason != nil {
		t.Errorf("listed = %+v, %v; want the one, muted without a reason", got, err)
	}
}

// Two flaws joined by a repeat quoting both lines: each shows its own mute,
// not the other's newer one. One without its own shows the other's.
func TestListFindingsOwnMuteFirst(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	_, ids := judged(t, db, "c1", t0, map[string]string{"one": FindingCritical, "two": FindingCritical})
	repeatIn(t, db, "c2", ids["one"], 3, "one", "two")
	kindOf := func(id int64) string {
		t.Helper()
		got, err := ListFindings(ctx, db, FindingFilter{Team: "a"})
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range got {
			if l.Finding.ID == id && l.Mute != nil {
				return l.Mute.Kind
			}
		}
		return ""
	}
	if _, _, err := InsertMute(ctx, db, ids["two"], 17, 7, "bob", MuteFalsePositive, "", t0); err != nil {
		t.Fatal(err)
	}
	if got := kindOf(ids["one"]); got != MuteFalsePositive {
		t.Errorf("without its own mute = %q, want the other's", got)
	}
	// Given on "one" first, so older than the one on "two".
	exec(t, db, `UPDATE mutes SET id = 100 WHERE finding_id = ?`, ids["two"])
	exec(t, db, `INSERT INTO mutes (id, team_slug, project_key, repo_slug, file, evidence_hashes, finding_id, pr_id, comment_id,
		muted_by, kind, reason) SELECT 1, team_slug, project_key, repo_slug, file, evidence_hashes, id, 17, 8, 'alice', ?, 'why'
		FROM findings WHERE id = ?`, MuteAcceptedRisk, ids["one"])
	if one, two := kindOf(ids["one"]), kindOf(ids["two"]); one != MuteAcceptedRisk || two != MuteFalsePositive {
		t.Errorf("mutes = %q and %q, want each its own", one, two)
	}
}

// The open critical flaws and the live report PRs holding them: one posted for
// a repeat counts for its flaw, a closed PR holds none, a fixed, muted or not
// critical finding counts nowhere.
func TestOpenCritical(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	count := func(want OpenCriticalFigures) {
		t.Helper()
		if got, err := OpenCritical(ctx, db, "a", nil); err != nil || got != want {
			t.Errorf("open critical = %+v, %v; want %+v", got, err, want)
		}
	}
	count(OpenCriticalFigures{})
	_, ids := judged(t, db, "c1", t0, map[string]string{"one": FindingCritical, "two": FindingCritical, "unposted": FindingCritical,
		"fixed": FindingCritical, "muted": FindingCritical, "minor": FindingNotCritical})
	exec(t, db, `UPDATE findings SET resolved_at = ? WHERE id = ?`, formatTime(t0), ids["fixed"])
	if _, _, err := InsertMute(ctx, db, ids["muted"], 17, 7, "alice", MuteFalsePositive, "", t0); err != nil {
		t.Fatal(err)
	}
	again := repeatIn(t, db, "c2", ids["two"], 21, "two")
	pr, err := InsertPR(ctx, db, newPR("a"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetPROpened(ctx, db, pr, 17, t0); err != nil {
		t.Fatal(err)
	}
	for i, id := range []int64{ids["one"], again, ids["fixed"], ids["muted"]} {
		if err := MarkReported(ctx, db, id, pr, int64(500+i), t0); err != nil {
			t.Fatal(err)
		}
	}
	count(OpenCriticalFigures{N: 3, InPRs: 2, PRs: 1})

	// A second repo's counts add up with the first's, or leave it alone.
	if _, err := InsertFindings(ctx, db, []Finding{{ScanID: 1, TeamSlug: "a", Project: "P", Repo: "other", Day: "2026-12-14",
		File: "a.go", Line: 1, EndLine: 1, Category: "xss", Evidence: []string{"e"}, EvidenceHashes: []string{"h"},
		Fingerprint: "f", Status: FindingCritical}}); err != nil {
		t.Fatal(err)
	}
	count(OpenCriticalFigures{N: 4, InPRs: 2, PRs: 1})
	for repo, want := range map[string]OpenCriticalFigures{"r": {N: 3, InPRs: 2, PRs: 1, LeftOut: 1, LeftOutRepos: 1},
		"other": {N: 1, LeftOut: 3, LeftOutRepos: 1}, "none": {LeftOut: 4, LeftOutRepos: 2}} {
		if got, err := OpenCritical(ctx, db, "a", only(repo)); err != nil || got != want {
			t.Errorf("open critical in %s = %+v, %v; want %+v", repo, got, err, want)
		}
	}
	exec(t, db, `DELETE FROM findings WHERE repo_slug = 'other'`)

	if err := SetPRState(ctx, db, pr, PRDeclined, t0); err != nil {
		t.Fatal(err)
	}
	count(OpenCriticalFigures{N: 3})
	if got, err := OpenCritical(ctx, db, "b", nil); err != nil || got != (OpenCriticalFigures{}) {
		t.Errorf("another team's = %+v, %v", got, err)
	}
}

// Open findings count by their age now, the ones fixed in the window by how
// long they took; a muted finding, another team's and one fixed before the
// window count nowhere.
func TestLifecycleStats(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	now := t0.Add(100 * day)
	n := 0
	add := func(team, status string, created time.Time, resolved *time.Time) int64 {
		t.Helper()
		n++
		ids, err := InsertAnswer(ctx, db, FindingSite{ScanID: 1, TeamSlug: team, Project: "P", Repo: "r", Day: "2026-12-14"},
			scan.Answer{Kept: []scan.Finding{idor("xss", 1, "line "+strconv.Itoa(n))}})
		if err != nil {
			t.Fatal(err)
		}
		id := ids.Kept[0]
		if err := SetVerdicts(ctx, db, []Verdict{{FindingID: id, Status: status, Reason: "r"}}); err != nil {
			t.Fatal(err)
		}
		exec(t, db, `UPDATE findings SET created_at = ?, resolved_at = ? WHERE id = ?`, formatTime(created),
			formatTimePtr(resolved), id)
		return id
	}
	for _, age := range []time.Duration{-time.Hour, 0, 7*day - time.Second, 7 * day, 30 * day, 90 * day, 100 * day} {
		add("a", FindingCritical, now.Add(-age), nil)
	}
	add("a", FindingNotCritical, now.Add(-8*day), nil)
	add("a", FindingJudgedDropped, now, nil)
	add("b", FindingCritical, now, nil)
	since := now.Add(-30 * day)
	for _, took := range []time.Duration{day, 3 * day, 10 * day} {
		add("a", FindingCritical, since.Add(-took), &since)
	}
	early := since.Add(-time.Second)
	add("a", FindingCritical, early.Add(-day), &early)
	for _, resolved := range []*time.Time{nil, &since} {
		id := add("a", FindingCritical, since.Add(-day), resolved)
		if _, _, err := InsertMute(ctx, db, id, 17, id, "x", MuteFalsePositive, "", t0); err != nil {
			t.Fatal(err)
		}
	}

	got, err := LifecycleStats(ctx, db, "a", StatsWindow{Since: since}, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := LifecycleFigures{
		Open:     []AgeBucket{{0, 7 * day, 3, 0}, {7 * day, 30 * day, 1, 1}, {30 * day, 90 * day, 1, 0}, {90 * day, 0, 2, 0}},
		Critical: ResolvedFigures{N: 3, Median: ptr(3 * day)},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("stats = %+v, want %+v", got, want)
	}
	// Left out, a repo has nothing open; what was fixed in it was fixed.
	for i := range want.Open {
		want.Open[i].Critical, want.Open[i].NotCritical = 0, 0
	}
	if got, err := LifecycleStats(ctx, db, "a", StatsWindow{Since: since}, now, only("other")); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("without the repo = %+v, %v; want %+v", got, err, want)
	}
}

// A repeat of a resolved row opens it again, once however many findings of
// the answer repeat it; a repeat of an open row reopens nothing.
func TestRepeatReopens(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	_, ids := judged(t, db, "c1", t0, map[string]string{"fixed": FindingCritical, "open": FindingCritical})
	next := newScan("a", "r", "c2")
	next.Fixed = []int64{ids["fixed"]}
	scanID, err := InsertScan(ctx, db, next, t0)
	if err != nil {
		t.Fatal(err)
	}
	if f := row(t, db, ids["fixed"]); f.ResolvedAt == nil {
		t.Fatalf("finding = %+v, want resolved", f)
	}

	got, err := CommitChunk(ctx, db, ChunkWrite{
		Site: FindingSite{ScanID: scanID, TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-15"},
		Call: CallOf(CallSite{TeamSlug: "a", Project: "P", Repo: "r", ScanID: &scanID, Day: "2026-12-15", Kind: CallScan},
			llm.OutcomeOK, llm.CallCost{}),
		Answer: scan.Answer{Kept: []scan.Finding{idor("injection", 9, "open"), idor("injection", 3, "fixed"),
			idor("xss", 4, "fixed", "y()")}},
		Marks: AnswerMarks{RepeatOf: map[int]int64{0: ids["open"], 1: ids["fixed"], 2: ids["fixed"]}},
	}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Reopened, []int64{ids["fixed"]}) {
		t.Errorf("reopened = %v, want %d once", got.Reopened, ids["fixed"])
	}
	if f := row(t, db, ids["fixed"]); f.ResolvedAt != nil || f.ResolvedScanID != nil {
		t.Errorf("finding = %+v, want open again", f)
	}
}

// CompleteScan ends the scan with its reason, once, and resolves nothing.
func TestCompleteScan(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	_, ids := judged(t, db, "c1", t0, map[string]string{"missed": FindingCritical})
	second, err := InsertScan(ctx, db, newScan("a", "r", "c2"), t0)
	if err != nil {
		t.Fatal(err)
	}
	at := t0.Add(time.Hour)
	if err := CompleteScan(ctx, db, second, EndChunkLimit, at); err != nil {
		t.Fatal(err)
	}
	if err := CompleteScan(ctx, db, second, "", at.Add(time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Errorf("completing twice = %v, want ErrNotFound", err)
	}
	s := mustScan(t)(GetScan(ctx, db, second))
	if s.Status != ScanCompleted || s.EndReason == nil || *s.EndReason != EndChunkLimit || s.FinishedAt == nil ||
		!s.FinishedAt.Equal(at) {
		t.Errorf("scan = %+v, want completed at the chunk limit at %v", s, at)
	}
	if f := row(t, db, ids["missed"]); f.ResolvedAt != nil || f.ResolvedScanID != nil || f.ResolvedReason != nil {
		t.Errorf("finding = %+v, want open", f)
	}
}

// Kept and repeat rows carry their file's blob id, a dropped one none.
func TestFileOIDStored(t *testing.T) {
	db := openTestDB(t)
	f := idor("xss", 3, "x()")
	site := FindingSite{ScanID: 1, TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-14",
		FileOIDs: map[string]string{f.File: "abc"}}
	if _, err := InsertAnswer(t.Context(), db, site, scan.Answer{Kept: []scan.Finding{f},
		Repeats: []scan.Repeat{{Finding: f, Of: 0}}, Dropped: []scan.Drop{{Finding: f, Reason: scan.DropNoEvidence}}}); err != nil {
		t.Fatal(err)
	}
	fs, err := ScanFindings(t.Context(), db, 1)
	if err != nil || len(fs) != 3 {
		t.Fatalf("findings = %+v, %v", fs, err)
	}
	for _, f := range fs {
		if stored := f.FileOID != nil && *f.FileOID == "abc"; stored != (f.Status != FindingDroppedValidation) {
			t.Errorf("%s row's blob id = %v", f.Status, f.FileOID)
		}
	}
}

// A scan resolves the findings it is told are fixed in the transaction that
// starts it: the judged, still open ones; whatever else is named keeps as it
// is.
func TestScanResolvesFindings(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	_, ids := judged(t, db, "c1", t0, map[string]string{"crit": FindingCritical, "minor": FindingNotCritical,
		"open": FindingCritical, "none": FindingJudgedDropped, "muted": FindingCritical, "new": FindingUnjudged})
	if _, _, err := InsertMute(ctx, db, ids["muted"], 1, 1, "alice", MuteFalsePositive, "", t0); err != nil {
		t.Fatal(err)
	}
	open, err := OpenFindings(ctx, db, "a", "P", "r")
	if err != nil || len(open) != 3 {
		t.Fatalf("open = %+v, %v; want crit, minor and open", open, err)
	}

	next := newScan("a", "r", "c2")
	next.Fixed = []int64{ids["crit"], ids["minor"], ids["none"], ids["muted"], ids["new"]}
	at := t0.Add(24 * time.Hour)
	second, err := InsertScan(ctx, db, next, at)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"crit", "minor"} {
		if f := row(t, db, ids[name]); f.ResolvedAt == nil || !f.ResolvedAt.Equal(at) || f.ResolvedScanID == nil ||
			*f.ResolvedScanID != second || f.ResolvedReason == nil || *f.ResolvedReason != ResolvedGone {
			t.Errorf("%s = %+v, want resolved by scan %d", name, f, second)
		}
	}
	for _, name := range []string{"open", "none", "muted", "new"} {
		if f := row(t, db, ids[name]); f.ResolvedAt != nil || f.ResolvedScanID != nil {
			t.Errorf("%s = %+v, want untouched", name, f)
		}
	}
	if open, err = OpenFindings(ctx, db, "a", "P", "r"); err != nil || len(open) != 1 || open[0].ID != ids["open"] {
		t.Errorf("open = %+v, %v; want the one left", open, err)
	}

	// A later scan's start does not move the stamp of one fixed already.
	next.CommitID, next.Fixed = "c3", []int64{ids["crit"], ids["open"]}
	third, err := ReplaceScan(ctx, db, second, EndHeadMoved, next, at.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if f := row(t, db, ids["crit"]); *f.ResolvedScanID != second || !f.ResolvedAt.Equal(at) {
		t.Errorf("crit = %+v, want scan %d's stamp kept", f, second)
	}
	if f := row(t, db, ids["open"]); f.ResolvedScanID == nil || *f.ResolvedScanID != third {
		t.Errorf("open = %+v, want resolved by the replacing scan %d", f, third)
	}
}
