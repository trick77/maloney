package run

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/store"
)

const pipeFile = "src/safe.pipe.ts"

// uiFiles are a user interface's. Of its own code only the pipe has a sink.
func uiFiles() map[string]string {
	return map[string]string{
		"package.json":      `{"dependencies":{"@angular/core":"20"}}`,
		"src/a.service.ts":  "import { Injectable } from '@angular/core';\nrun(input); // VULN\n",
		pipeFile:            "import { Pipe } from '@angular/core';\nthis.s.bypassSecurityTrustHtml(v);\nrun(input); // VULN\n",
		"src/user.model.ts": "export interface User {}\n",
	}
}

// Repos never scanned, one a day: the ones with a backend first, whatever the
// names, a repo of client code alone after them.
func TestClientOnlyRepoWaits(t *testing.T) {
	e := newEnv(t, 50)
	e.scan.MaxReposPerDay = 1
	e.addRepo("PRJ", "a-ui", uiFiles())
	e.addRepo("PRJ", "b-api", goFiles(1))
	mono := uiFiles()
	mono["zeta/main.go"] = vulnFile("main")
	e.addRepo("PRJ", "c-mono", mono)
	tm := team("t1", whole("PRJ"))

	r := e.runner()
	logs := logTo(r)
	e.runDay(r, tm, day1)
	if got := e.scannedRepos("t1"); !equalRepos(got, "b-api") {
		t.Fatalf("day 1 scans = %v, want the backend", got)
	}
	if got := linesOf(logs, "repo_deferred"); len(got) != 1 || !strings.Contains(got[0], `"repo":"a-ui"`) {
		t.Errorf("repo_deferred = %q, want one line, of a-ui", got)
	}
	if e.hasClone("t1", "PRJ", "a-ui") {
		t.Error("the deferred repo's clone is still there")
	}
	e.runDay(e.runner(), tm, day2)
	if n := len(e.fetches("t1", "PRJ", "a-ui")); n != 1 {
		t.Errorf("a-ui fetched %d times by day 2, want once", n)
	}
	e.runDay(e.runner(), tm, day3)
	if got := e.scannedRepos("t1"); !equalRepos(got, "b-api", "c-mono", "a-ui") {
		t.Errorf("scans = %v, want a-ui last", got)
	}
}

// Client code alone is scanned the same day when no backend is left to go
// first. A repo that cannot be scanned holds nothing up.
func TestClientOnlyReposAlone(t *testing.T) {
	e := newEnv(t, 50)
	e.addRepo("PRJ", "a-ui", uiFiles())
	e.addRepo("PRJ", "b-ui", uiFiles())
	e.bb.setNoHTTPClone(e.addRepo("PRJ", "c-broken", goFiles(1)), true)
	e.runDay(e.runner(), team("t1", whole("PRJ")), day1)
	if got := e.scannedRepos("t1"); !equalRepos(got, "a-ui", "b-ui") {
		t.Errorf("scans = %v, want both", got)
	}
}

// Client code without a sink is not read, and in no count of what is.
func TestQuietClientFilesNotRead(t *testing.T) {
	e := newEnv(t, 50)
	content := uiFiles()
	content["zeta/main.go"] = vulnFile("main")
	e.addRepo("PRJ", "a", content)
	tm := team("t1", whole("PRJ"))
	if got, want := e.filesOn(tm, day1), []string{"zeta/main.go", "package.json", pipeFile}; !slices.Equal(got, want) {
		t.Fatalf("read %q, want %q", got, want)
	}
	s := e.lastScan("t1", "PRJ", "a")
	if s.Status != store.ScanCompleted || s.FilesTotal != 3 || s.FilesScanned != 3 || s.FilesUnchanged != 0 ||
		s.FilesClientUnread != 2 {
		t.Errorf("scan = %+v, want 3 files read, 2 left out", s)
	}
	if got := e.filesOn(tm, day2); len(got) != 0 || len(e.fetches("t1", "PRJ", "a")) != 1 {
		t.Errorf("day 2 read %q, want the repo skipped without a fetch", got)
	}
}

// A file read before that has lost its sink since: read on while its finding is
// open, as only the judge can tell. Without one its row goes: it would be due
// for good, and the repo cloned every day.
func TestFileTurnedQuiet(t *testing.T) {
	for name, tc := range map[string]struct {
		body     string
		unjudged bool
		read     bool
	}{
		"finding open":         {"import { Pipe } from '@angular/core';\n// checked now\nrun(input); // VULN\n", false, true},
		"finding never judged": {"import { Pipe } from '@angular/core';\n// checked now\nrun(input); // VULN\n", true, true},
		"finding gone":         {"import { Pipe } from '@angular/core';\n", false, false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, 50)
			e.scan.RescanAfterDays = 30
			repo := e.addRepo("PRJ", "a", uiFiles())
			tm := team("t1", whole("PRJ"))
			e.runDay(e.runner(), tm, day1)
			if _, ok := e.known("a")[pipeFile]; !ok {
				t.Fatalf("known = %v, want the pipe read", e.known("a"))
			}
			if tc.unjudged {
				e.exec(`UPDATE findings SET status = 'unjudged' WHERE file = ?`, pipeFile)
			}
			e.commit(repo, pipeFile, tc.body)
			if got := slices.Contains(e.filesOn(tm, day2), pipeFile); got != tc.read {
				t.Errorf("day 2 read the pipe: %v, want %v", got, tc.read)
			}
			if _, ok := e.known("a")[pipeFile]; ok != tc.read {
				t.Errorf("the pipe's row is there: %v, want %v", ok, tc.read)
			}
			e.clock.Advance(31 * 24 * time.Hour)
			e.runDay(e.runner(), tm, day3) // all due again
			before := len(e.fetches("t1", "PRJ", "a"))
			e.runDay(e.runner(), tm, day4)
			if n := len(e.fetches("t1", "PRJ", "a")); before != 3 || n != before {
				t.Errorf("%d fetches after day 3, %d after day 4; want 3 each", before, n)
			}
		})
	}
}

func (e *env) exec(query string, args ...any) {
	e.t.Helper()
	if _, err := e.db.ExecContext(e.t.Context(), query, args...); err != nil {
		e.t.Fatal(err)
	}
}

// The finding that puts a quiet file on a scan's list is settled while the scan
// runs: the list stays, else the scan would pay for its first files again.
func TestQuietFileSettledMeanwhile(t *testing.T) {
	e := newEnv(t, 50)
	repo := e.addRepo("PRJ", "a", uiFiles())
	tm := team("t1", whole("PRJ"))
	e.runDay(e.runner(), tm, day1)

	e.scan.MaxCallsPerDay = 1
	e.commit(repo, "package.json", uiFiles()["package.json"]+"\n\n\n\n\n") // too long to share a chunk
	e.commit(repo, pipeFile, "import { Pipe } from '@angular/core';\n//\n//\n//\nrun(input); // VULN\n")
	if got := e.filesOn(tm, day2); !slices.Equal(got, []string{"package.json"}) {
		t.Fatalf("day 2 read %q, want the first file alone", got)
	}
	if s := e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanRunning || !slices.Equal(s.QuietFiles, []string{pipeFile}) {
		t.Fatalf("scan after day 2 = %+v, want it running, the pipe on its list", s)
	}
	e.exec(`UPDATE findings SET status = 'muted' WHERE file = ?`, pipeFile)
	if got := e.filesOn(tm, day3); !slices.Equal(got, []string{pipeFile}) {
		t.Errorf("day 3 read %q, want the scan to go on with the pipe", got)
	}
}

// A scan that runs out of calls goes on over the same files.
func TestQuietFilesResumed(t *testing.T) {
	e := newEnv(t, 2) // the profile and one chunk on day one
	content := uiFiles()
	content[pipeFile] += "//\n//\n//\n" // too long to share a chunk
	e.addRepo("PRJ", "a", content)
	tm := team("t1", whole("PRJ"))
	got := e.filesOn(tm, day1)
	if s := e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanRunning {
		t.Fatalf("scan after day 1 = %+v, want it running", s)
	}
	before := len(e.model.scannedFiles())
	r := e.runner()
	logs := logTo(r)
	e.runDay(r, tm, day2)
	got = append(got, slices.Concat(e.model.scannedFiles()[before:]...)...)
	if want := []string{"package.json", pipeFile}; !slices.Equal(got, want) {
		t.Errorf("read %q over two days, want %q", got, want)
	}
	if n := linesOf(logs, "scan_order_changed"); len(n) != 0 {
		t.Errorf("the order changed under the scan: %q", n)
	}
}
