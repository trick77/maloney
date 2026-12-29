package run

import (
	"bytes"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/ship/kit/logging"
	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

// Every scan and judge call shows the team notes of the scan's commit, a
// resumed scan's too when the branch has other notes by then; the profile
// call, whose answer is stored, shows none. The log says how long they are,
// never what they say.
func TestTeamNotes(t *testing.T) {
	const old, changed = "Behind the gateway, NOTESMARK.", "Public since today."
	e := newEnv(t, 2)
	content := goFiles(2)
	content[scan.NotesPath] = old + "\n"
	repo := e.addRepo("PRJ", "a", content)
	tm := team("t1", whole("PRJ"))
	var logs bytes.Buffer
	runDay := func(day string) {
		r := e.runner()
		r.log = slog.New(logging.NewECSHandler(&logs, slog.LevelDebug, "maloney", "test", nil))
		if err := r.RunDay(logging.With(waittest.Context(t), "team", tm.Slug), tm, day); err != nil {
			t.Fatal(err)
		}
	}

	runDay(day1)
	if s := e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanRunning {
		t.Fatalf("scan after day 1 = %+v, want running", s)
	}
	e.commit(repo, scan.NotesPath, changed)
	runDay(day2)
	if s := e.scans("t1")[0]; s.Status != store.ScanCompleted {
		t.Fatalf("scan after day 2 = %+v, want completed", s)
	}

	kinds := map[string]int{}
	for i, p := range e.model.prompts {
		kinds[e.model.kinds[i]]++
		if e.model.kinds[i] == scan.ProfileSchemaName {
			if strings.Contains(p, "NOTESMARK") || strings.Contains(strings.ToLower(p), "team note") {
				t.Error("the profile call shows the notes, or speaks of them")
			}
			continue
		}
		if !strings.Contains(p, "\n> "+old+"\n") || strings.Contains(p, changed) {
			t.Errorf("call %d (%s) does not show the notes of the scan's commit", i, e.model.kinds[i])
		}
	}
	if kinds[scan.ProfileSchemaName] != 1 || kinds[scan.SchemaName] != 2 || kinds[scan.JudgeSchemaName] == 0 {
		t.Errorf("calls = %v, want a profile, two chunks and a judge", kinds)
	}
	for _, shown := range e.model.scannedFiles() {
		if slices.Contains(shown, scan.NotesPath) {
			t.Error("the notes were scanned as code")
		}
	}

	if s := e.scans("t1")[0]; !s.TeamNotes || s.RepoProfile == nil || strings.Contains(*s.RepoProfile, "NOTESMARK") {
		t.Errorf("scan = %+v, want it marked, without the notes' text", s)
	}
	if strings.Contains(logs.String(), "NOTESMARK") {
		t.Error("the notes' text is in the log")
	}
	line := ""
	for l := range strings.SplitSeq(logs.String(), "\n") {
		if strings.Contains(l, `"team_notes"`) {
			line = l
			break
		}
	}
	for _, want := range []string{`"team":"t1"`, `"length":30`, `"cut":false`} {
		if !strings.Contains(line, want) {
			t.Errorf("log line %q lacks %s", line, want)
		}
	}
}

// A symlink in the notes' place is no notes, and no error.
func TestTeamNotesSymlink(t *testing.T) {
	e := newEnv(t, 5)
	repo := e.addRepo("PRJ", "a", goFiles(1))
	repo.remote.AddEntry("120000", scan.NotesPath, []byte("../f01.go"))
	repo.head = repo.remote.Commit()
	e.runDay(e.runner(), team("t1", whole("PRJ")), day1)
	if s := e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanCompleted || s.CommitID != repo.head || s.TeamNotes {
		t.Fatalf("scan = %+v, want completed at the symlink's commit, without notes", s)
	}
	for _, p := range e.model.prompts {
		if strings.Contains(p, "Team notes") {
			t.Error("a symlink was read as notes")
		}
	}
}
