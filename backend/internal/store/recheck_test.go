package store

import (
	"database/sql"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
)

// recheckSite is a running scan of team a's P/r at c2, api/orders.go at blob
// oid2 in it.
func recheckSite(t *testing.T, db *sql.DB) FindingSite {
	t.Helper()
	id, err := InsertScan(t.Context(), db, newScan("a", "r", "c2"), t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return FindingSite{ScanID: id, TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-15",
		FileOIDs: map[string]string{"api/orders.go": "oid2"}}
}

// judgeRun is a judge run of two rounds.
func judgeRun() scan.JudgeRun {
	return scan.JudgeRun{Calls: []scan.JudgeCall{{Round: 1, Outcome: llm.OutcomeOK}, {Round: 2, Outcome: llm.OutcomeOK}}}
}

// judgeRounds are the rounds of the judge calls stored for a scan, in order.
func judgeRounds(t *testing.T, db *sql.DB, scanID int64) []int {
	t.Helper()
	var out []int
	if err := eachRow(t.Context(), db, "judge rounds", func(rows *sql.Rows) error {
		var round int
		err := rows.Scan(&round)
		out = append(out, round)
		return err
	}, `SELECT round FROM calls WHERE scan_id = ? AND kind = ? AND team_slug = 'a' AND project_key = 'P'
		AND repo_slug = 'r' AND day = '2026-12-15' ORDER BY id`, scanID, CallJudge); err != nil {
		t.Fatal(err)
	}
	return out
}

// A held finding stays open with the verdict it had and is seen at the scan
// that missed it; a dropped one is resolved by that scan.
func TestCommitRecheck(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	_, ids := judged(t, db, "c1", t0, map[string]string{"held": FindingCritical, "minor": FindingNotCritical,
		"dropped": FindingCritical})
	exec(t, db, `UPDATE findings SET proof = '["p1","p2"]' WHERE id = ?`, ids["held"])
	before := map[string]Finding{}
	for name, id := range ids {
		before[name] = row(t, db, id)
	}
	site := recheckSite(t, db)
	now := t0.Add(2 * time.Hour)
	seen := map[string]scan.Finding{"held": idor("injection", 21, "held", "new line"), "minor": idor("injection", 30, "minor")}
	if err := CommitRecheck(ctx, db, site, judgeRun(), []Recheck{
		{FindingID: ids["held"], Held: true, Seen: seen["held"]},
		{FindingID: ids["dropped"]},
		{FindingID: ids["minor"], Held: true, Seen: seen["minor"]},
	}, now); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"held", "minor"} {
		if got := row(t, db, ids[name]); !reflect.DeepEqual(got, before[name]) {
			t.Errorf("%s = %+v, want it untouched: %+v", name, got, before[name])
		}
	}
	d := row(t, db, ids["dropped"])
	if d.ResolvedAt == nil || !d.ResolvedAt.Equal(now) || d.ResolvedScanID == nil || *d.ResolvedScanID != site.ScanID ||
		d.ResolvedReason == nil || *d.ResolvedReason != ResolvedJudgeCleared {
		t.Errorf("dropped = %+v, want it resolved as %s by scan %d", d, ResolvedJudgeCleared, site.ScanID)
	}
	d.ResolvedAt, d.ResolvedScanID, d.ResolvedReason = nil, nil, nil
	if !reflect.DeepEqual(d, before["dropped"]) {
		t.Errorf("dropped = %+v, want its verdict untouched: %+v", d, before["dropped"])
	}

	rows, err := ScanFindings(ctx, db, site.ScanID)
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows of the scan = %+v, %v; want a sighting per held finding", rows, err)
	}
	for i, name := range []string{"held", "minor"} {
		r, want := rows[i], seen[name]
		if r.Status != FindingRepeat || r.RepeatOf == nil || *r.RepeatOf != ids[name] || r.FileOID == nil || *r.FileOID != "oid2" ||
			r.Line != want.Line || !slices.Equal(r.Evidence, want.Evidence) ||
			!slices.Equal(r.EvidenceHashes, scan.EvidenceHashes(want)) || r.JudgeReason != nil || r.ResolvedAt != nil {
			t.Errorf("sighting of %s = %+v", name, r)
		}
	}
	if got := judgeRounds(t, db, site.ScanID); !slices.Equal(got, []int{1, 2}) {
		t.Errorf("judge calls of the scan, by round = %v, want 1 and 2", got)
	}

	listed, err := ListFindings(ctx, db, FindingFilter{Team: "a", States: []string{StateOpen}})
	if err != nil || len(listed) != 2 {
		t.Fatalf("open = %+v, %v; want the two held", listed, err)
	}
	for _, l := range listed {
		line := 21
		if l.Finding.ID == ids["minor"] {
			line = 30
		}
		if want := (Sighting{ScanID: site.ScanID, CommitID: "c2", Line: line, EndLine: line}); l.Seen != want {
			t.Errorf("finding %d seen at %+v, want %+v", l.Finding.ID, l.Seen, want)
		}
	}
}

// A sighting may carry a secret when the judged row may, though the lines left
// show none, and when its own lines do.
func TestCommitRecheckKeepsSecret(t *testing.T) {
	const key = `apiKey := "ghp_abcdefghijklmnopqrstuvwxyz0123"`
	db := openTestDB(t)
	_, ids := judged(t, db, "c1", t0, map[string]string{key: FindingCritical, "cut": FindingCritical,
		"plain": FindingCritical})
	exec(t, db, `UPDATE findings SET has_secret = 1 WHERE id = ?`, ids["cut"])
	exec(t, db, `UPDATE findings SET has_secret = 0 WHERE id = ?`, ids[key])
	site := recheckSite(t, db)
	checks := []Recheck{
		{FindingID: ids["cut"], Held: true, Seen: idor("injection", 21, "cut")},
		{FindingID: ids[key], Held: true, Seen: idor("injection", 22, key)},
		{FindingID: ids["plain"], Held: true, Seen: idor("injection", 23, "plain")},
	}
	if err := CommitRecheck(t.Context(), db, site, judgeRun(), checks, t0); err != nil {
		t.Fatal(err)
	}
	rows, err := ScanFindings(t.Context(), db, site.ScanID)
	if err != nil || len(rows) != len(checks) {
		t.Fatalf("rows of the scan = %+v, %v; want a sighting per finding", rows, err)
	}
	for i, want := range []bool{true, true, false} {
		if rows[i].HasSecret != want {
			t.Errorf("sighting %+v: has_secret = %v, want %v", rows[i], rows[i].HasSecret, want)
		}
	}
}

// What was muted or resolved while the judge was asked keeps that, whatever
// the judge said, and gets no sighting.
func TestCommitRecheckNoLongerOpen(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	_, ids := judged(t, db, "c1", t0, map[string]string{"muted": FindingCritical, "muted too": FindingCritical,
		"fixed": FindingCritical, "fixed too": FindingNotCritical})
	site := recheckSite(t, db)
	for i, name := range []string{"muted", "muted too"} {
		if _, _, err := InsertMute(ctx, db, ids[name], 17, int64(7+i), "alice", MuteFalsePositive, "", t0); err != nil {
			t.Fatal(err)
		}
	}
	if err := resolve(ctx, db, 99, []int64{ids["fixed"], ids["fixed too"]}, ResolvedGone, t0); err != nil {
		t.Fatal(err)
	}
	before := findingRows(t, db)
	if err := CommitRecheck(ctx, db, site, judgeRun(), []Recheck{
		{FindingID: ids["muted"], Held: true, Seen: idor("injection", 21, "muted")},
		{FindingID: ids["muted too"]},
		{FindingID: ids["fixed"], Held: true, Seen: idor("injection", 22, "fixed")},
		{FindingID: ids["fixed too"]},
	}, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := findingRows(t, db); !reflect.DeepEqual(got, before) {
		t.Errorf("findings = %v, want them unchanged: %v", got, before)
	}
	if got := judgeRounds(t, db, site.ScanID); !slices.Equal(got, []int{1, 2}) {
		t.Errorf("judge calls of the scan, by round = %v, want 1 and 2", got)
	}
}

// A mute on a repeat settles the flaw, though its judged row stays open: no
// sighting, no resolve.
func TestCommitRecheckMutedRepeat(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	_, ids := judged(t, db, "c1", t0, map[string]string{"held": FindingCritical, "dropped": FindingCritical})
	checks := []Recheck{
		{FindingID: ids["held"], Held: true, Seen: idor("injection", 21, "held")},
		{FindingID: ids["dropped"], Held: true, Seen: idor("injection", 22, "dropped")},
	}
	first := recheckSite(t, db)
	if err := CommitRecheck(ctx, db, first, judgeRun(), checks, t0); err != nil {
		t.Fatal(err)
	}
	repeats, err := ScanFindings(ctx, db, first.ScanID, FindingRepeat)
	if err != nil || len(repeats) != 2 {
		t.Fatalf("repeats = %+v, %v; want two", repeats, err)
	}
	for i, r := range repeats {
		if _, _, err := InsertMute(ctx, db, r.ID, 17, int64(7+i), "alice", MuteFalsePositive, "", t0); err != nil {
			t.Fatal(err)
		}
	}
	if err := EndScan(ctx, db, first.ScanID, ScanCompleted, "", t0); err != nil {
		t.Fatal(err)
	}

	before := findingRows(t, db)
	checks[1] = Recheck{FindingID: ids["dropped"]}
	if err := CommitRecheck(ctx, db, recheckSite(t, db), judgeRun(), checks, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := findingRows(t, db); !reflect.DeepEqual(got, before) {
		t.Errorf("findings = %v, want them unchanged: %v", got, before)
	}
}

// A check stored, whatever it says, ends the scan's failures in a row; a run
// without one does not.
func TestCommitRecheckResetsFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		checks func(id int64) []Recheck
		want   int
	}{
		"held": {func(id int64) []Recheck {
			return []Recheck{{FindingID: id, Held: true, Seen: idor("injection", 21, "x")}}
		}, 0},
		"cleared": {func(id int64) []Recheck { return []Recheck{{FindingID: id}} }, 0},
		"none":    {func(int64) []Recheck { return nil }, 2},
	} {
		t.Run(name, func(t *testing.T) {
			db := openTestDB(t)
			_, ids := judged(t, db, "c1", t0, map[string]string{"x": FindingCritical})
			site := recheckSite(t, db)
			failTwice(t, db, site.ScanID)
			if err := CommitRecheck(t.Context(), db, site, judgeRun(), tc.checks(ids["x"]), t0); err != nil {
				t.Fatal(err)
			}
			if s := mustScan(t)(GetScan(t.Context(), db, site.ScanID)); s.FailedAttempts != tc.want {
				t.Errorf("failed attempts = %d, want %d", s.FailedAttempts, tc.want)
			}
		})
	}
}

// A run that settled nothing was paid for all the same.
func TestCommitRecheckCallsOnly(t *testing.T) {
	db := openTestDB(t)
	site := recheckSite(t, db)
	if err := CommitRecheck(t.Context(), db, site, judgeRun(), nil, t0); err != nil {
		t.Fatal(err)
	}
	if got := judgeRounds(t, db, site.ScanID); !slices.Equal(got, []int{1, 2}) {
		t.Errorf("judge calls of the scan, by round = %v, want 1 and 2", got)
	}
}

// The resolve, the last write, fails: the calls and the sighting before it go
// with it.
func TestCommitRecheckRollsBack(t *testing.T) {
	db := openTestDB(t)
	_, ids := judged(t, db, "c1", t0, map[string]string{"held": FindingCritical, "dropped": FindingCritical})
	site := recheckSite(t, db)
	exec(t, db, `CREATE TRIGGER refuse BEFORE UPDATE OF resolved_at ON findings BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	before := findingRows(t, db)
	if err := CommitRecheck(t.Context(), db, site, judgeRun(), []Recheck{
		{FindingID: ids["held"], Held: true, Seen: idor("injection", 21, "held")},
		{FindingID: ids["dropped"]},
	}, t0); err == nil {
		t.Fatal("a refused write was no error")
	}
	if got := findingRows(t, db); !reflect.DeepEqual(got, before) {
		t.Errorf("findings = %v, want them unchanged: %v", got, before)
	}
	if got := judgeRounds(t, db, site.ScanID); len(got) != 0 {
		t.Errorf("judge calls of the scan, by round = %v, want none", got)
	}
}
