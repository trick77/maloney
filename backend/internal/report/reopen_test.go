package report

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/bitbucket"
	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/store"
)

// closedPR stores an opened report PR row for P/r with Bitbucket id prID,
// closed as state.
func closedPR(t *testing.T, d Deps, prID int, state string) int64 {
	t.Helper()
	id, err := store.InsertPR(t.Context(), d.DB, store.NewPR{TeamSlug: "red", Project: "P", Repo: "r",
		Branch: day, CommitID: "head"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPROpened(t.Context(), d.DB, id, prID); err != nil {
		t.Fatal(err)
	}
	if err := store.SetPRState(t.Context(), d.DB, id, state, t0); err != nil {
		t.Fatal(err)
	}
	return id
}

// A declined row whose PR Bitbucket has open again is recorded open; one
// still declined stays so. No row, or a latest row that is merged, asks
// Bitbucket nothing.
func TestReopened(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	d := deps(db, bb)
	tm := testTeam(config.EN)

	if got, err := Reopened(t.Context(), d, tm, "P", "r"); err != nil || got {
		t.Fatalf("no row: Reopened() = %v, %v", got, err)
	}
	closedPR(t, d, 7, store.PRMerged)
	if got, err := Reopened(t.Context(), d, tm, "P", "r"); err != nil || got {
		t.Fatalf("merged: Reopened() = %v, %v", got, err)
	}
	if len(bb.calls) != 0 {
		t.Fatalf("calls = %v, want none", bb.calls)
	}

	id := closedPR(t, d, 8, store.PRDeclined)
	bb.prs = append(bb.prs, fakePR{id: 8, branch: day, state: "DECLINED"})
	if got, err := Reopened(t.Context(), d, tm, "P", "r"); err != nil || got {
		t.Fatalf("still declined: Reopened() = %v, %v", got, err)
	}
	if p := livePR(t, db); p != nil {
		t.Fatalf("live = %+v, want none", p)
	}

	bb.prs[0].state = "OPEN"
	if got, err := New(d).Reopened(t.Context(), tm, "P", "r"); err != nil || !got {
		t.Fatalf("reopened: Reopened() = %v, %v", got, err)
	}
	if p := livePR(t, db); p == nil || p.ID != id || p.State != store.PROpen || p.ClosedAt != nil {
		t.Errorf("live = %+v, want row %d open", p, id)
	}
	if want := []string{"PRState 8", "PRState 8"}; !slices.Equal(bb.calls, want) {
		t.Errorf("calls = %v, want %v", bb.calls, want)
	}
}

// A reopen check that fails in Report does not block the report: logged at
// WARN, the declined PR counts as not reopened, and the call goes on to the
// gate and opens the new PR.
func TestReportReopenCheckFails(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	d := deps(db, bb)
	var logs bytes.Buffer
	d.Log = slog.New(slog.NewTextHandler(&logs, nil))
	closedPR(t, d, 8, store.PRDeclined)
	bb.prs = append(bb.prs, fakePR{id: 8, branch: day, state: "DECLINED"})
	bb.failPRState = &bitbucket.StatusError{Method: "GET", Path: "/pull-requests/8", Status: http.StatusBadGateway}
	scanID := newScan(t, db, commit)
	insert(t, db, distinct(scanID, 1)...)

	asked := 0
	res, err := Gated(t.Context(), d, testTeam(config.EN), scanID, func(context.Context) bool { asked++; return true })
	if err != nil || res != (Result{Opened: true, Posted: 1}) || asked != 1 {
		t.Errorf("report = %+v, %v, gate asked %d; want the PR opened past the failed check", res, err, asked)
	}
	if len(bb.created) != 1 {
		t.Errorf("PRs created = %d, want 1", len(bb.created))
	}
	if got := logs.String(); !strings.Contains(got, "level=WARN msg=report_pr_reopen_unchecked") {
		t.Errorf("logs = %s, want the failed check at WARN", got)
	}
}

// A PR Bitbucket no longer has is not reopened; a client that cannot be
// built is an error, the row left declined.
func TestReopenedGoneOrError(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	d := deps(db, bb)
	tm := testTeam(config.EN)
	closedPR(t, d, 9, store.PRDeclined)

	if got, err := Reopened(t.Context(), d, tm, "P", "r"); err != nil || got {
		t.Fatalf("gone: Reopened() = %v, %v", got, err)
	}
	d.Bitbucket = func(*config.Team) (Bitbucket, error) { return nil, errors.New("no client") }
	if got, err := Reopened(t.Context(), d, tm, "P", "r"); err == nil || got {
		t.Errorf("client error: Reopened() = %v, %v; want the error", got, err)
	}
	if p := livePR(t, db); p != nil {
		t.Errorf("live = %+v, want none", p)
	}
}
