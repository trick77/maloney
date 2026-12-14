package report

import (
	"errors"
	"testing"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/store"
)

// Settle closes a row whose PR Bitbucket has declined, keeps one still open,
// and answers false for a repo with none.
func TestSettle(t *testing.T) {
	db := openTestDB(t)
	bb := newFakeBB()
	d := deps(db, bb)
	tm := testTeam(config.EN)

	if live, err := Settle(t.Context(), d, tm, "P", "r"); err != nil || live {
		t.Fatalf("no PR: Settle() = %v, %v; want false", live, err)
	}
	id, err := store.InsertPR(t.Context(), db, store.NewPR{TeamSlug: "red", Project: "P", Repo: "r",
		Branch: day, CommitID: "head"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPROpened(t.Context(), db, id, 7); err != nil {
		t.Fatal(err)
	}
	bb.prs = append(bb.prs, fakePR{id: 7, branch: day, state: "OPEN"})
	if live, err := Settle(t.Context(), d, tm, "P", "r"); err != nil || !live {
		t.Fatalf("open PR: Settle() = %v, %v; want true", live, err)
	}
	bb.prs[0].state = "MERGED"
	d.Clock = nil // the wall clock stands in
	if live, err := New(d).Settle(t.Context(), tm, "P", "r"); err != nil || live {
		t.Fatalf("merged PR: Settle() = %v, %v; want false", live, err)
	}
	if p := livePR(t, db); p != nil {
		t.Errorf("live = %+v, want the row closed", p)
	}
}

// Settle on a client that cannot be built leaves the row live and says so.
func TestSettleClientError(t *testing.T) {
	db := openTestDB(t)
	if _, err := store.InsertPR(t.Context(), db, store.NewPR{TeamSlug: "red", Project: "P", Repo: "r",
		Branch: day, CommitID: "head"}, t0); err != nil {
		t.Fatal(err)
	}
	d := Deps{DB: db, Bitbucket: func(*config.Team) (Bitbucket, error) { return nil, errors.New("no client") }}
	if live, err := Settle(t.Context(), d, testTeam(config.EN), "P", "r"); err == nil || !live {
		t.Errorf("Settle() = %v, %v; want live and the error", live, err)
	}
	if p := livePR(t, db); p == nil {
		t.Error("row closed on an error")
	}
}
