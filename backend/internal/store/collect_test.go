package store

import (
	"reflect"
	"testing"
	"time"
)

func TestInsertFetch(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	scanID, size := int64(7), int64(4096)
	want := []Fetch{
		{ID: 1, TeamSlug: "a", Project: "P", Repo: "r", ScanID: &scanID, Outcome: FetchOK,
			Duration: 1500 * time.Millisecond, SizeBytes: &size, CreatedAt: t0},
		{ID: 2, TeamSlug: "a", Project: "P", Repo: "r2", Outcome: FetchTooLarge, CreatedAt: t0.Add(time.Minute)},
		{ID: 3, TeamSlug: "b", Project: "P", Repo: "r", Outcome: FetchFailed, Duration: time.Second,
			CreatedAt: t0.Add(time.Hour)},
	}
	for _, f := range want {
		if err := InsertFetch(ctx, db, f, f.CreatedAt); err != nil {
			t.Fatal(err)
		}
	}
	if err := InsertFetch(ctx, db, Fetch{TeamSlug: "a", Project: "P", Repo: "r", Outcome: "maybe"}, t0); err == nil {
		t.Error("unknown outcome accepted")
	}

	rows, err := db.QueryContext(ctx, `
		SELECT id, team_slug, project_key, repo_slug, scan_id, outcome, duration_ms, size_bytes, created_at
		FROM fetches ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []Fetch
	for rows.Next() {
		var f Fetch
		var ms int64
		var created string
		if err := rows.Scan(&f.ID, &f.TeamSlug, &f.Project, &f.Repo, &f.ScanID, &f.Outcome, &ms, &f.SizeBytes, &created); err != nil {
			t.Fatal(err)
		}
		f.Duration = time.Duration(ms) * time.Millisecond
		if f.CreatedAt, err = parseTime("created_at", created); err != nil {
			t.Fatal(err)
		}
		got = append(got, f)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("fetches = %+v, want %+v", got, want)
	}
}

func TestInsertForgeError(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	scanID := int64(7)
	want := []ForgeError{
		{ID: 1, TeamSlug: "a", ScanID: &scanID, Method: "GET", Status: 503, CreatedAt: t0},
		{ID: 2, TeamSlug: "b", Method: "POST", Status: 0, CreatedAt: t0.Add(time.Minute)},
	}
	for _, e := range want {
		if err := InsertForgeError(ctx, db, e, e.CreatedAt); err != nil {
			t.Fatal(err)
		}
	}
	if err := InsertForgeError(ctx, db, ForgeError{TeamSlug: "a", Method: "GET", Status: -1}, t0); err == nil {
		t.Error("negative status accepted")
	}

	rows, err := db.QueryContext(ctx, `SELECT id, team_slug, scan_id, method, status, created_at FROM forge_errors ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []ForgeError
	for rows.Next() {
		var e ForgeError
		var created string
		if err := rows.Scan(&e.ID, &e.TeamSlug, &e.ScanID, &e.Method, &e.Status, &created); err != nil {
			t.Fatal(err)
		}
		if e.CreatedAt, err = parseTime("created_at", created); err != nil {
			t.Fatal(err)
		}
		got = append(got, e)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("forge errors = %+v, want %+v", got, want)
	}
}
