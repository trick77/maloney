package run

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/gitrepo/gittest"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

const day4 = "2026-12-17"

// jsFile is a file with one flagged line that imports the files named: five
// lines with up to four of them.
func jsFile(name string, imports ...string) string {
	var b strings.Builder
	for _, imp := range imports {
		fmt.Fprintf(&b, "const %s = require('./%s.js');\n", imp, imp)
	}
	fmt.Fprintf(&b, "run('%s' + input); // VULN\n", name)
	for strings.Count(b.String(), "\n") < 5 {
		b.WriteString("// more\n")
	}
	return b.String()
}

// filesOn runs the day and returns the files its scan calls showed, call
// after call.
func (e *env) filesOn(tm *config.Team, day string) []string {
	e.t.Helper()
	before := len(e.model.scannedFiles())
	e.runDay(e.runner(), tm, day)
	return slices.Concat(e.model.scannedFiles()[before:]...)
}

func (e *env) known(repo string) map[string]store.KnownFile {
	e.t.Helper()
	known, err := store.KnownFiles(e.t.Context(), e.db, "t1", "PRJ", repo)
	if err != nil {
		e.t.Fatal(err)
	}
	return known
}

// A scan reads what changed and what imports it directly
// (TestChangedFileBringsItsImports has what it imports), in the order of the
// repository; of the rest the findings stay, a file that is gone is forgotten.
func TestScanReadsWhatChanged(t *testing.T) {
	e := newEnv(t, 20)
	repo := e.addRepo("PRJ", "a", map[string]string{
		"a.js": jsFile("a", "lib"), "b.js": jsFile("b", "a"), "c.js": jsFile("c"), "gone.js": jsFile("gone"),
		"lib.js": jsFile("lib")})
	tm := team("t1", whole("PRJ"))
	if got, want := e.filesOn(tm, day1), []string{"a.js", "b.js", "c.js", "gone.js", "lib.js"}; !slices.Equal(got, want) {
		t.Fatalf("day 1 read %q, want %q", got, want)
	}

	gittest.Git(t, repo.remote.Work, "rm", "-q", "gone.js")
	e.commit(repo, "lib.js", jsFile("lib")+"// changed\n")
	if got, want := e.filesOn(tm, day2), []string{"a.js", "lib.js"}; !slices.Equal(got, want) {
		t.Errorf("day 2 read %q, want %q", got, want)
	}
	s := e.lastScan("t1", "PRJ", "a")
	if s.Status != store.ScanCompleted || s.FilesTotal != 2 || s.FilesScanned != 2 || s.FilesUnchanged != 2 {
		t.Errorf("scan 2 = %+v, want 2 files read, 2 unchanged", s)
	}
	known := e.known("a")
	if got, want := slices.Sorted(maps.Keys(known)), []string{"a.js", "b.js", "c.js", "lib.js"}; !slices.Equal(got, want) {
		t.Errorf("known files = %q, want %q", got, want)
	}
	if known["a.js"].ScanID != s.ID || known["c.js"].ScanID == s.ID {
		t.Errorf("known files = %+v, want a.js read by scan %d, c.js by the first", known, s.ID)
	}
	open, err := store.OpenFindings(t.Context(), e.db, "t1", "PRJ", "a")
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, f := range open {
		files = append(files, f.File)
	}
	slices.Sort(files)
	if want := []string{"a.js", "b.js", "c.js", "lib.js"}; !slices.Equal(files, want) {
		t.Errorf("open findings in %q, want %q", files, want)
	}
}

// A change to a file everything imports brings the first importers only.
func TestImportersBounded(t *testing.T) {
	e := newEnv(t, 50)
	content := map[string]string{"lib.js": jsFile("lib")}
	var want []string
	for i := range maxImporters + 2 {
		name := fmt.Sprintf("u%02d", i)
		content[name+".js"] = jsFile(name, "lib")
		if i < maxImporters {
			want = append(want, name+".js")
		}
	}
	repo := e.addRepo("PRJ", "a", content)
	tm := team("t1", whole("PRJ"))
	e.runDay(e.runner(), tm, day1)

	e.commit(repo, "lib.js", jsFile("lib")+"// changed\n")
	got := e.filesOn(tm, day2)
	slices.Sort(got)
	if want := append([]string{"lib.js"}, want...); !slices.Equal(got, want) {
		t.Errorf("day 2 read %q, want %q", got, want)
	}
}

// A changed or new file is shown together with the unchanged files it imports
// itself: a flaw that lies in both is found only where both are in the prompt.
// What those import stays out, and so does what else imports them.
func TestChangedFileBringsItsImports(t *testing.T) {
	e := newEnv(t, 20)
	e.scan.ChunkTokens = 100
	repo := e.addRepo("PRJ", "a", map[string]string{
		"db.js": jsFile("db", "pool"), "orders_controller.js": jsFile("orders", "db"), "other.js": jsFile("other"),
		"pool.js": jsFile("pool"), "users_controller.js": jsFile("users", "db")})
	tm := team("t1", whole("PRJ"))
	e.runDay(e.runner(), tm, day1)

	for _, c := range []struct{ day, changed string }{{day2, "orders_controller.js"}, {day3, "stock_controller.js"}} {
		e.commit(repo, c.changed, jsFile(c.changed, "db")+"// changed\n")
		e.runDay(e.runner(), tm, c.day)
		calls := e.model.scannedFiles()
		got := slices.Sorted(slices.Values(calls[len(calls)-1]))
		if want := []string{"db.js", c.changed}; !slices.Equal(got, want) {
			t.Errorf("%s: the chunk shows %q, want %q", c.day, got, want)
		}
		if s := e.lastScan("t1", "PRJ", "a"); s.FilesTotal != 2 || s.FilesScanned != 2 || e.known("a")["db.js"].ScanID != s.ID {
			t.Errorf("%s: scan = %+v, want both files read and recorded", c.day, s)
		}
	}
}

// A changed file that imports many brings the first ones only.
func TestImportsBounded(t *testing.T) {
	e := newEnv(t, 50)
	e.scan.ChunkTokens = 100
	content := map[string]string{}
	var imports, want []string
	for i := range maxImports + 2 {
		name := fmt.Sprintf("u%02d", i)
		content[name+".js"] = jsFile(name)
		imports = append(imports, name)
		if i < maxImports {
			want = append(want, name+".js")
		}
	}
	content["a.js"] = jsFile("a", imports...)
	repo := e.addRepo("PRJ", "a", content)
	tm := team("t1", whole("PRJ"))
	e.runDay(e.runner(), tm, day1)

	e.commit(repo, "a.js", jsFile("a", imports...)+"// changed\n")
	got := e.filesOn(tm, day2)
	slices.Sort(got)
	if want := append([]string{"a.js"}, want...); !slices.Equal(got, want) {
		t.Errorf("day 2 read %q, want %q", got, want)
	}
}

// The files the chunk limit left unread bring nothing: read again before them
// in every scan, what they import would use the limit up each time.
func TestUnreadRestBringsNoImports(t *testing.T) {
	e := newEnv(t, 50)
	e.scan.MaxChunksPerRepo = 2
	e.addRepo("PRJ", "a", map[string]string{
		"a.js": jsFile("a"), "b.js": jsFile("b"), "x.js": jsFile("x", "a", "b"), "y.js": jsFile("y", "a", "b")})
	tm := team("t1", whole("PRJ"))
	if got, want := e.filesOn(tm, day1), []string{"a.js", "b.js"}; !slices.Equal(got, want) {
		t.Fatalf("day 1 read %q, want %q", got, want)
	}
	if got, want := e.filesOn(tm, day2), []string{"x.js", "y.js"}; !slices.Equal(got, want) {
		t.Errorf("day 2 read %q, want the rest %q", got, want)
	}
}

// A scan cut between its chunks goes on with the rest of its own list, though
// by then files it left out are due again: none it read is read twice, none
// left out, none added.
func TestResumeKeepsTheList(t *testing.T) {
	e := newEnv(t, 20)
	repo := e.addRepo("PRJ", "a", map[string]string{
		"a.js": jsFile("a", "lib"), "b.js": jsFile("b", "lib"), "c.js": jsFile("c"), "d.js": jsFile("d"),
		"lib.js": jsFile("lib")})
	tm := team("t1", whole("PRJ"))
	e.runDay(e.runner(), tm, day1)

	e.commit(repo, "lib.js", jsFile("lib")+"// changed\n")
	before := e.model.calls(scan.SchemaName)
	ctx, cancel := context.WithCancel(waittest.Context(t))
	defer cancel()
	e.model.onScan = func(n int) {
		if n == before+2 {
			cancel()
		}
	}
	if err := e.runner().RunDay(ctx, tm, day2); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunDay() = %v, want canceled", err)
	}
	e.model.onScan = nil
	cut := e.lastScan("t1", "PRJ", "a")
	if cut.Status != store.ScanRunning || cut.NextIndex != 1 || cut.FilesTotal != 3 {
		t.Fatalf("scan after the shutdown = %+v, want running at index 1 of 3 files", cut)
	}
	if _, ok := e.known("a")["a.js"]; !ok {
		t.Error("the file behind the cursor is not recorded")
	}

	e.clock.Advance(100 * 24 * time.Hour)
	if got, want := e.filesOn(tm, day2), []string{"b.js", "lib.js"}; !slices.Equal(got, want) {
		t.Errorf("resumed scan read %q, want %q", got, want)
	}
	s := e.lastScan("t1", "PRJ", "a")
	if s.ID != cut.ID || s.Status != store.ScanCompleted || s.OrderHash != cut.OrderHash || s.FilesScanned != 3 {
		t.Errorf("scan = %+v, want scan %d completed over its 3 files", s, cut.ID)
	}
	// a.js was read before the 100 days, so it is due with the two left out.
	if got, want := e.filesOn(tm, day3), []string{"a.js", "c.js", "d.js"}; !slices.Equal(got, want) {
		t.Errorf("the scan after it read %q, want the files due again %q", got, want)
	}
}

// Until its files are due again an unchanged repository is not even cloned;
// then they are read again.
func TestRescanAfterDays(t *testing.T) {
	e := newEnv(t, 20)
	e.scan.RescanAfterDays = 30
	e.addRepo("PRJ", "a", goFiles(2))
	tm := team("t1", whole("PRJ"))
	if got := e.filesOn(tm, day1); len(got) != 2 {
		t.Fatalf("day 1 read %q", got)
	}

	e.clock.Advance(29 * 24 * time.Hour)
	if got := e.filesOn(tm, day2); len(got) != 0 || len(e.fetches("t1", "PRJ", "a")) != 1 || len(e.scans("t1")) != 1 {
		t.Errorf("after 29 days: read %q, %d scans; want the repo skipped without a fetch", got, len(e.scans("t1")))
	}
	e.clock.Advance(24 * time.Hour)
	if got, want := e.filesOn(tm, day3), []string{"f01.go", "f02.go"}; !slices.Equal(got, want) {
		t.Errorf("after 30 days: read %q, want %q", got, want)
	}
	if got := e.filesOn(tm, day4); len(got) != 0 || len(e.fetches("t1", "PRJ", "a")) != 2 {
		t.Errorf("the day after: read %q, want the repo skipped", got)
	}
}

// The profile is asked for once and taken over, by a scan after a scan that
// took it over too, until it is due again.
func TestProfileTakenOver(t *testing.T) {
	e := newEnv(t, 20)
	e.scan.RescanAfterDays = 30
	repo := e.addRepo("PRJ", "a", goFiles(1))
	tm := team("t1", whole("PRJ"))
	e.runDay(e.runner(), tm, day1)
	first := e.lastScan("t1", "PRJ", "a")
	if first.RepoProfile == nil {
		t.Fatalf("scan 1 = %+v, want its profile stored", first)
	}
	change := func(n int, day string) *store.Scan {
		t.Helper()
		e.clock.Advance(14 * 24 * time.Hour)
		e.commit(repo, "f01.go", vulnFile("f01")+fmt.Sprintf("// change %d\n", n))
		if got := e.filesOn(tm, day); !slices.Equal(got, []string{"f01.go"}) {
			t.Fatalf("%s read %q, want f01.go", day, got)
		}
		return e.lastScan("t1", "PRJ", "a")
	}
	for n, day := range []string{day2, day3} {
		s := change(n+1, day)
		if s.RepoProfile == nil || *s.RepoProfile != *first.RepoProfile || e.model.calls(scan.ProfileSchemaName) != 1 ||
			e.budgetUsed("t1", day) != 1 {
			t.Errorf("%s: scan = %+v after %d profile calls, want scan 1's profile and one call", day, s,
				e.model.calls(scan.ProfileSchemaName))
		}
	}
	// 42 days after scan 1, 14 after the one before.
	if change(3, day4); e.model.calls(scan.ProfileSchemaName) != 2 {
		t.Errorf("profile calls = %d, want a second after 30 days", e.model.calls(scan.ProfileSchemaName))
	}
}

// A profile given up on is stored empty and tells the next scan nothing: it
// asks again.
func TestEmptyProfileNotTakenOver(t *testing.T) {
	e := newEnv(t, 20)
	repo := e.addRepo("PRJ", "a", goFiles(1))
	e.model.failProfiles = MaxFailures
	tm := team("t1", whole("PRJ"))
	for _, day := range []string{day1, day2, day3, day4} {
		e.runDay(e.runner(), tm, day)
	}
	if s := e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanCompleted || storedProfile(s) != "" {
		t.Fatalf("scan = %+v, want completed with the empty profile", s)
	}
	e.commit(repo, "f01.go", vulnFile("f01")+"// changed\n")
	e.runDay(e.runner(), tm, "2026-12-18")
	if s := e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanCompleted || storedProfile(s) == "" ||
		e.model.calls(scan.ProfileSchemaName) != MaxFailures+1 {
		t.Errorf("scan = %+v after %d profile calls, want its own profile", s, e.model.calls(scan.ProfileSchemaName))
	}
}

// A new head that changed no file to read costs a clone once and no call: its
// scan completes empty, resolves nothing, and takes no repo of the day from
// another.
func TestNothingToRead(t *testing.T) {
	e := newEnv(t, 20)
	e.scan.MaxReposPerDay = 1
	a := e.addRepo("PRJ", "a", goFiles(1))
	tm := team("t1", whole("PRJ"))
	e.runDay(e.runner(), tm, day1)
	calls := len(e.model.scannedFiles())

	e.commit(a, "README.md", "changed\n")
	e.addRepo("PRJ", "b", goFiles(1))
	e.addRepo("PRJ", "c", map[string]string{"README.md": "nothing to scan here\n"})
	e.runDay(e.runner(), tm, day2)
	if got := e.scannedRepos("t1"); !equalRepos(got, "a", "b") {
		t.Fatalf("scans after day 2 = %v, want b, the day's one repo", got)
	}
	e.runDay(e.runner(), tm, day3)
	if got := e.scannedRepos("t1"); !equalRepos(got, "a", "b", "c", "a") {
		t.Fatalf("scans after day 3 = %v, want c and a, neither counted", got)
	}
	if n := e.budgetUsed("t1", day3); n != 0 || len(e.model.scannedFiles()) != calls+1 {
		t.Errorf("day 3 = %d calls, want none", n)
	}
	s := e.lastScan("t1", "PRJ", "a")
	if s.Status != store.ScanCompleted || s.EndReason != nil || s.CommitID != a.head || s.FilesTotal != 0 ||
		s.FilesUnchanged != 1 || s.RepoProfile != nil || e.reporter.counts()[s.ID] != 1 {
		t.Errorf("a's scan = %+v, want completed at %s over no file, and reported", s, a.head)
	}
	if open, err := store.OpenFindings(t.Context(), e.db, "t1", "PRJ", "a"); err != nil || len(open) != 1 {
		t.Errorf("open findings = %+v, %v; want f01's still open", open, err)
	}
	e.runDay(e.runner(), tm, day4)
	if n := len(e.fetches("t1", "PRJ", "a")) + len(e.fetches("t1", "PRJ", "c")); n != 3 {
		t.Errorf("%d fetches of a and c, want none after day 3", n)
	}
}

// A file no chunk can show is not recorded, so every scan tries it again; it
// costs no call, not even the profile's.
func TestSkippedFileNotRecorded(t *testing.T) {
	e := newEnv(t, 20)
	repo := e.addRepo("PRJ", "a", goFiles(1))
	e.scan.ChunkTokens = 4
	tm := team("t1", whole("PRJ"))
	e.runDay(e.runner(), tm, day1)
	if s := e.lastScan("t1", "PRJ", "a"); s.FilesSkipped != 1 || len(e.known("a")) != 0 || e.budgetUsed("t1", day1) != 0 {
		t.Fatalf("scan = %+v, known %v; want the file skipped, unrecorded, no call", s, e.known("a"))
	}
	e.scan.ChunkTokens = 10
	e.commit(repo, "README.md", "changed\n")
	if got := e.filesOn(tm, day2); !slices.Equal(got, []string{"f01.go"}) {
		t.Errorf("day 2 read %q, want the file skipped before", got)
	}
}

// What a scan found in a file but never had judged is lost with it, so the
// next scan reads that file again though it did not change.
func TestUnjudgedFileReadAgain(t *testing.T) {
	e := newEnv(t, 20)
	repo := e.addRepo("PRJ", "a", map[string]string{"clean.go": "package main\n\nfunc a() {\n\tb()\n}\n", "f01.go": vulnFile("f01")})
	tm := team("t1", whole("PRJ"))
	e.model.failJudges = MaxFailures
	for _, day := range []string{day1, day2, day3} {
		e.runDay(e.runner(), tm, day)
	}
	if s := e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanCompleted || !e.known("a")["f01.go"].Unsettled {
		t.Fatalf("scan = %+v, want completed with f01's finding unjudged", s)
	}
	e.commit(repo, "README.md", "changed\n")
	if got := e.filesOn(tm, day4); !slices.Equal(got, []string{"f01.go"}) {
		t.Errorf("day 4 read %q, want the file whose finding was not judged", got)
	}
	if open, err := store.OpenFindings(t.Context(), e.db, "t1", "PRJ", "a"); err != nil || len(open) != 1 {
		t.Errorf("open findings = %+v, %v; want f01's judged now", open, err)
	}
}

// The chunk limit cuts between files: one it falls into is read to its end,
// though a file in front of it changes before every scan. The next scan gets
// to the files after it.
func TestChunkLimitFinishesFile(t *testing.T) {
	e := newEnv(t, 50)
	e.scan.MaxChunksPerRepo = 2
	repo := e.addRepo("PRJ", "a", map[string]string{
		"a.go": vulnFile("a"), "big.go": vulnFile("big") + strings.Repeat("// line\n", 4), "z.go": vulnFile("z")})
	tm := team("t1", whole("PRJ"))
	if got, want := e.filesOn(tm, day1), []string{"a.go", "big.go", "big.go", "big.go"}; !slices.Equal(got, want) {
		t.Fatalf("day 1 read %q, want %q", got, want)
	}
	if s := e.lastScan("t1", "PRJ", "a"); !isCut(s) || s.FilesScanned != 2 || e.known("a")["big.go"].ScanID != s.ID {
		t.Fatalf("scan = %+v, known %+v; want it cut after big.go, recorded", s, e.known("a"))
	}

	e.commit(repo, "a.go", vulnFile("a")+"// changed\n")
	if got, want := e.filesOn(tm, day2), []string{"a.go", "z.go"}; !slices.Equal(got, want) {
		t.Errorf("day 2 read %q, want %q", got, want)
	}
	if s := e.lastScan("t1", "PRJ", "a"); s.Status != store.ScanCompleted || s.EndReason != nil {
		t.Errorf("scan 2 = %+v, want completed at the end of its list", s)
	}
}

// A file larger than the chunk limit allows is read to its end when it comes
// first.
func TestChunkLimitReadsFirstFileWhole(t *testing.T) {
	e := newEnv(t, 50)
	e.scan.MaxChunksPerRepo = 2
	e.addRepo("PRJ", "a", map[string]string{
		"big.go": vulnFile("big") + strings.Repeat("// line\n", 60), "f01.go": vulnFile("f01")})
	tm := team("t1", whole("PRJ"))
	first := e.filesOn(tm, day1)
	s := e.lastScan("t1", "PRJ", "a")
	if len(first) <= 2 || slices.Contains(first, "f01.go") || !isCut(s) || s.FilesScanned != 1 {
		t.Fatalf("day 1 read %q, scan %+v; want big.go to its end, then the cut", first, s)
	}
	if got := e.filesOn(tm, day2); !slices.Equal(got, []string{"f01.go"}) {
		t.Errorf("day 2 read %q, want the rest", got)
	}
}
