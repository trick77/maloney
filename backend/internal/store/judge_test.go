package store

import (
	"database/sql"
	"slices"
	"testing"

	"github.com/trick77/maloney/internal/scan"
)

func TestSetRepoProfile(t *testing.T) {
	db := openTestDB(t)
	res, err := db.Exec(`INSERT INTO scans (team_slug, project_key, repo_slug, branch, commit_id, status)
		VALUES ('a', 'P', 'r', 'master', 'abc', 'running')`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	profile := scan.RepoProfile{Frameworks: []string{"Express"}}.JSON()
	if err := SetRepoProfile(t.Context(), db, id, profile); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := db.QueryRow(`SELECT repo_profile FROM scans WHERE id = ?`, id).Scan(&got); err != nil || got != profile {
		t.Errorf("repo_profile = %q, %v", got, err)
	}
	if err := SetRepoProfile(t.Context(), db, id+1, profile); err == nil {
		t.Error("a missing scan is an error")
	}
}

func TestVerdictOf(t *testing.T) {
	for verdict, status := range map[string]string{
		scan.VerdictCritical: FindingCritical, scan.VerdictNotCritical: FindingNotCritical, scan.VerdictDropped: FindingJudgedDropped,
	} {
		v, ok := VerdictOf(7, scan.JudgedCandidate{Verdict: verdict, Reason: "r", Proof: []string{"p"}, Judged: true})
		if !ok || v.FindingID != 7 || v.Status != status || v.Reason != "r" || !slices.Equal(v.Proof, []string{"p"}) {
			t.Errorf("%s: %+v", verdict, v)
		}
	}
	if _, ok := VerdictOf(7, scan.JudgedCandidate{}); ok {
		t.Error("no verdict, no update")
	}
}

// failTwice records two failures in a row at the scan's cursor.
func failTwice(t *testing.T, db *sql.DB, scanID int64) {
	t.Helper()
	for want := 1; want <= 2; want++ {
		if n, err := FailChunk(t.Context(), db, scanID, nil, t0); err != nil || n != want {
			t.Fatalf("failure %d = %d, %v", want, n, err)
		}
	}
}

// A verdict stored ends the scan's failures in a row; a run without one, or of
// no scan, does not.
func TestCommitJudgeRunResetsFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		judged, noScan bool
		want           int
	}{
		"verdict":          {judged: true, want: 0},
		"no verdict":       {want: 2},
		"verdict, no scan": {judged: true, noScan: true, want: 2},
	} {
		t.Run(name, func(t *testing.T) {
			db := openTestDB(t)
			ctx := t.Context()
			id, err := InsertScan(ctx, db, newScan("a", "r", "c1"), t0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := InsertAnswer(ctx, db, FindingSite{ScanID: id, TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-14"},
				scan.Answer{Kept: []scan.Finding{idor("xss", 1, "x")}}); err != nil {
				t.Fatal(err)
			}
			rows, err := ScanFindings(ctx, db, id, FindingUnjudged)
			if err != nil || len(rows) != 1 {
				t.Fatalf("rows = %+v, %v", rows, err)
			}
			failTwice(t, db, id)
			cands, rowOf := CandidatesOf(rows)
			run := judgeRun()
			run.Judged = []scan.JudgedCandidate{{Candidate: cands[0], Verdict: scan.VerdictNotCritical,
				Reason: "limited_impact", Judged: tc.judged}}
			site := CallSite{TeamSlug: "a", Project: "P", Repo: "r", ScanID: &id, Day: "2026-12-14"}
			if tc.noScan {
				site.ScanID = nil
			}
			if err := CommitJudgeRun(ctx, db, site, run, rowOf); err != nil {
				t.Fatal(err)
			}
			if s := mustScan(t)(GetScan(ctx, db, id)); s.FailedAttempts != tc.want {
				t.Errorf("failed attempts = %d, want %d", s.FailedAttempts, tc.want)
			}
		})
	}
}

func TestSetVerdicts(t *testing.T) {
	db := openTestDB(t)
	site := FindingSite{ScanID: 1, TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-14"}
	f1, f2 := idor("auth_bypass", 4, "return repo.findById(id);"), idor("injection", 5, "x")
	f1.Related = []string{"UserRepository", "auth.middleware"}
	ids, err := InsertAnswer(t.Context(), db, site, scan.Answer{Kept: []scan.Finding{f1, f2}})
	if err != nil {
		t.Fatal(err)
	}
	err = SetVerdicts(t.Context(), db, []Verdict{
		{FindingID: ids.Kept[0], Status: FindingCritical, Reason: "critical", Proof: []string{"a", "b"}},
		{FindingID: ids.Kept[1], Status: FindingNotCritical, Reason: scan.ReasonUndecided},
	})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := FileFindings(t.Context(), db, "a", "P", "r", f1.File)
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows %d, %v", len(rows), err)
	}
	r1, r2 := rows[0], rows[1]
	if r1.Status != FindingCritical || *r1.JudgeReason != "critical" || !slices.Equal(r1.Proof, []string{"a", "b"}) ||
		!slices.Equal(r1.Related, f1.Related) {
		t.Errorf("row 1 = %+v", r1)
	}
	if r2.Status != FindingNotCritical || *r2.JudgeReason != scan.ReasonUndecided || len(r2.Proof) != 0 || len(r2.Related) != 0 {
		t.Errorf("row 2 = %+v", r2)
	}

	// One run is one transaction: a finding no longer unjudged rolls back
	// every verdict of the run.
	more, err := InsertAnswer(t.Context(), db, site, scan.Answer{Kept: []scan.Finding{idor("xss", 9, "y")}})
	if err != nil {
		t.Fatal(err)
	}
	err = SetVerdicts(t.Context(), db, []Verdict{
		{FindingID: more.Kept[0], Status: FindingJudgedDropped, Reason: "out_of_scope"},
		{FindingID: ids.Kept[0], Status: FindingNotCritical, Reason: "limited_impact"},
	})
	if err == nil {
		t.Fatal("a judged finding was judged again")
	}
	var status string
	if err := db.QueryRow(`SELECT status FROM findings WHERE id = ?`, more.Kept[0]).Scan(&status); err != nil || status != FindingUnjudged {
		t.Errorf("status = %q, %v: the run was not rolled back", status, err)
	}
	if err := SetVerdicts(t.Context(), db, []Verdict{{FindingID: more.Kept[0], Status: FindingRepeat}}); err == nil {
		t.Error("a status no verdict sets was accepted")
	}

	v, ok := VerdictOf(more.Kept[0], scan.JudgedCandidate{
		Verdict: scan.VerdictDropped, Reason: scan.ReasonNotAttackerControlled, Judged: true,
	})
	if !ok {
		t.Fatal("a dropped verdict is an update")
	}
	if err := SetVerdicts(t.Context(), db, []Verdict{v}); err != nil {
		t.Fatal(err)
	}
	var reason string
	if err := db.QueryRow(`SELECT status, judge_reason FROM findings WHERE id = ?`, more.Kept[0]).Scan(&status, &reason); err != nil ||
		status != "judged_dropped" || reason != "not_attacker_controlled" {
		t.Errorf("stored %q/%q, %v", status, reason, err)
	}
}
