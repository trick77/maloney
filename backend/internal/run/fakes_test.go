package run

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/forge"
	"github.com/trick77/maloney/internal/gitrepo"
	"github.com/trick77/maloney/internal/gitrepo/gittest"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/report"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
)

// TestMain keeps the developer's and a hook's git settings out of the
// fixture's git.
func TestMain(m *testing.M) {
	gittest.Isolate()
	os.Exit(m.Run())
}

const (
	day1 = "2026-12-14"
	day2 = "2026-12-15"
	day3 = "2026-12-16"
	// server is every fixture team's Bitbucket.
	server = "https://bitbucket.example.invalid"
)

// env is one test's world: a real database, a real git client, fake
// Bitbucket, model, reporter and clock.
type env struct {
	t        *testing.T
	db       *sql.DB
	git      *gitrepo.Client
	clones   string
	clock    *fakeClock
	bb       *fakeBB
	model    *fakeModel
	reporter *fakeReporter
	scan     config.Scan
}

func newEnv(t *testing.T, maxCalls int) *env {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "maloney.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := store.Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	clones := filepath.Join(t.TempDir(), "clones")
	clock := &fakeClock{now: time.Date(2026, 12, 14, 3, 0, 0, 0, time.UTC)}
	return &env{
		t: t, db: db, clones: clones,
		git:      gitrepo.New(gittest.Bin(t), clones, 1<<30),
		clock:    clock,
		bb:       &fakeBB{repos: map[repoKey]*fakeRepo{}, projects: map[string][]*fakeRepo{}, git: gittest.Bin(t)},
		model:    &fakeModel{},
		reporter: &fakeReporter{db: db, reports: map[int64]int{}, opened: map[int64]int{}, now: clock.Now},
		// Each fixture file (5 lines) costs about 8 under lineCount: one file
		// per chunk. Repos per day high enough for the tests that scan
		// several in a day; the repo limit's tests set their own. The chunk
		// cap out of reach but for the chunk limit's tests, the cost cap
		// (1000 USD) but for the cost limit's.
		scan: config.Scan{DayStartHour: 2, MaxCallsPerDay: maxCalls, MaxReposPerDay: 10, MaxChunksPerRepo: 1000,
			ChunkTokens: 10, RescanAfterDays: 90, MaxNanoUSDPerDay: 1000 * usd},
	}
}

// lineCount is the test's token counter: one token per line.
func lineCount(s string) int { return strings.Count(s, "\n") + 1 }

// runner is a fresh Runner on the env, as after a restart.
func (e *env) runner() *Runner {
	e.t.Helper()
	r, err := New(Deps{
		DB: e.db, Scan: e.scan, Git: e.git,
		Forge:    func(*config.Team) (Forge, error) { return e.bb, nil },
		Model:    func(*config.Team) (scan.Asker, error) { return e.model, nil },
		Reporter: e.reporter,
		Now:      e.clock.Now,
		Sleep:    e.clock.Sleep,
		Count:    lineCount,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func team(slug string, projects ...config.ProjectScope) *config.Team {
	return &config.Team{Slug: slug, Projects: projects, ExcludeRepos: config.DefaultExcludeRepos(),
		Forge: config.Forge{BaseURL: server, Username: "bot"}, SecurityScan: true}
}

func whole(key string) config.ProjectScope { return config.ProjectScope{Key: key} }

// vulnFile is a five-line Go file with one flagged line.
func vulnFile(name string) string {
	return "package main\n\nfunc " + name + "(input string) string {\n\treturn \"SELECT " + name +
		" \" + input // VULN\n}\n"
}

// goFiles are n fixture files f01.go … with one finding each.
func goFiles(n int) map[string]string {
	out := map[string]string{}
	for i := 1; i <= n; i++ {
		name := fmt.Sprintf("f%02d", i)
		out[name+".go"] = vulnFile(name)
	}
	return out
}

// addRepo serves a fixture repository and lists it on the fake Bitbucket
// under project, in Bitbucket's spelling.
func (e *env) addRepo(project, slug string, content map[string]string) *fakeRepo {
	e.t.Helper()
	rem := gittest.Serve(e.t, gittest.Options{Token: "bot-token"})
	for _, p := range slices.Sorted(maps.Keys(content)) {
		rem.Stage(p, []byte(content[p]))
	}
	r := &fakeRepo{project: project, slug: slug, remote: rem, head: rem.Commit()}
	e.bb.add(r)
	return r
}

// commit commits a file to the repo's default branch.
func (e *env) commit(r *fakeRepo, name, body string) {
	e.t.Helper()
	head := r.remote.CommitFile(name, []byte(body))
	e.bb.mu.Lock()
	r.head = head
	e.bb.mu.Unlock()
}

func (e *env) runDay(r *Runner, tm *config.Team, day string) {
	e.t.Helper()
	if err := r.RunDay(waittest.Context(e.t), tm, day); err != nil {
		e.t.Fatalf("RunDay(%s, %s) = %v", tm.Slug, day, err)
	}
}

// scans are the team's scans, oldest first.
func (e *env) scans(teamSlug string) []store.Scan {
	e.t.Helper()
	rows, err := e.db.QueryContext(e.t.Context(), `SELECT id FROM scans WHERE team_slug = ? ORDER BY id`, teamSlug)
	if err != nil {
		e.t.Fatal(err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			e.t.Fatal(err)
		}
		ids = append(ids, id)
	}
	_ = rows.Close()
	var out []store.Scan
	for _, id := range ids {
		s, err := store.GetScan(e.t.Context(), e.db, id)
		if err != nil || s == nil {
			e.t.Fatalf("GetScan(%d) = %v, %v", id, s, err)
		}
		out = append(out, *s)
	}
	return out
}

// fetches are the repo's fetch rows, oldest first; of the row only what the
// runner decides.
func (e *env) fetches(teamSlug, project, repo string) []store.Fetch {
	e.t.Helper()
	rows, err := e.db.QueryContext(e.t.Context(), `SELECT scan_id, outcome, size_bytes FROM fetches
		WHERE team_slug = ? AND project_key = ? AND repo_slug = ? ORDER BY id`, teamSlug, project, repo)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []store.Fetch
	for rows.Next() {
		var f store.Fetch
		if err := rows.Scan(&f.ScanID, &f.Outcome, &f.SizeBytes); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		e.t.Fatal(err)
	}
	return out
}

// wantFetch checks one fetch row: its outcome, its scan (0 for none), and a
// size for an ok one only.
func (e *env) wantFetch(f store.Fetch, outcome string, scanID int64) {
	e.t.Helper()
	var got int64
	if f.ScanID != nil {
		got = *f.ScanID
	}
	sized := f.SizeBytes != nil && *f.SizeBytes > 0
	if f.Outcome != outcome || got != scanID || sized != (outcome == store.FetchOK) {
		e.t.Errorf("fetch = %s of scan %d, sized %t; want %s of scan %d", f.Outcome, got, sized, outcome, scanID)
	}
}

// lastScan is the repo's newest scan.
func (e *env) lastScan(teamSlug, project, repo string) *store.Scan {
	e.t.Helper()
	s, err := store.LastScan(e.t.Context(), e.db, teamSlug, project, repo)
	if err != nil || s == nil {
		e.t.Fatalf("LastScan(%s/%s) = %v, %v", project, repo, s, err)
	}
	return s
}

func (e *env) dayOutcome(teamSlug, day string) string {
	e.t.Helper()
	d, err := store.GetDay(e.t.Context(), e.db, teamSlug, day)
	if err != nil || d == nil {
		e.t.Fatalf("GetDay(%s) = %v, %v", day, d, err)
	}
	if d.Outcome == nil {
		return ""
	}
	return *d.Outcome
}

func (e *env) budgetUsed(teamSlug, day string) int {
	e.t.Helper()
	n, err := store.BudgetCallsUsed(e.t.Context(), e.db, teamSlug, day)
	if err != nil {
		e.t.Fatal(err)
	}
	return n
}

// hasClone reports whether the repo's clone is on disk.
func (e *env) hasClone(teamSlug, project, repo string) bool {
	e.t.Helper()
	_, err := e.git.Head(e.t.Context(), gitrepo.Repo{Team: teamSlug, Project: project, Slug: repo})
	if err != nil && !errors.Is(err, gitrepo.ErrNoClone) {
		e.t.Fatal(err)
	}
	return err == nil
}

// --- fake Bitbucket --------------------------------------------------------

type fakeRepo struct {
	project, slug string
	remote        *gittest.Remote
	head          string
	archived      bool
	// noHTTPClone leaves the HTTP clone URL out of the repo's info.
	noHTTPClone bool
}

func (r *fakeRepo) info() forge.Repo {
	info := forge.Repo{Slug: r.slug, Project: r.project, Archived: r.archived, CloneURL: r.remote.URL}
	if r.noHTTPClone {
		info.CloneURL = ""
	}
	return info
}

// setNoHTTPClone sets r.noHTTPClone.
func (f *fakeBB) setNoHTTPClone(r *fakeRepo, none bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r.noHTTPClone = none
}

type fakeBB struct {
	mu       sync.Mutex
	repos    map[repoKey]*fakeRepo
	projects map[string][]*fakeRepo
	// fail, when set, answers a call (method name, project, repo; repo ""
	// for ListProjectRepos) with its error instead; nil goes on.
	fail func(method, project, repo string) error
	// git is the git binary ChangedPaths diffs the remote with.
	git string
	// compares counts the ChangedPaths calls.
	compares int
	// headScans are the scans the BranchHead calls were marked with
	// (forge.WithScan), in order; 0 for none.
	headScans []int64
}

func (f *fakeBB) branchHeadScans() []int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.headScans)
}

// failing is f.fail's answer; f.mu held.
func (f *fakeBB) failing(method, project, repo string) error {
	if f.fail == nil {
		return nil
	}
	return f.fail(method, project, repo)
}

// setFail replaces f.fail.
func (f *fakeBB) setFail(fail func(method, project, repo string) error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = fail
}

// serverError is a Bitbucket 500.
func serverError(path string) error {
	return &forge.StatusError{Method: http.MethodGet, Path: path, Status: http.StatusInternalServerError}
}

func (f *fakeBB) add(r *fakeRepo) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.repos[keyOf(r.project, r.slug)] = r
	p := strings.ToUpper(r.project)
	f.projects[p] = append(f.projects[p], r)
}

func notFound(path string) error {
	return &forge.StatusError{Method: http.MethodGet, Path: path, Status: http.StatusNotFound}
}

func (f *fakeBB) repo(project, repo string) (*fakeRepo, error) {
	r := f.repos[keyOf(project, repo)]
	if r == nil {
		return nil, notFound(project + "/" + repo)
	}
	return r, nil
}

func (f *fakeBB) ListProjectRepos(_ context.Context, project string) ([]forge.Repo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failing("ListProjectRepos", project, ""); err != nil {
		return nil, err
	}
	list, ok := f.projects[strings.ToUpper(project)]
	if !ok {
		return nil, notFound(project)
	}
	var out []forge.Repo
	for _, r := range list {
		out = append(out, r.info())
	}
	return out, nil
}

func (f *fakeBB) RepoInfo(_ context.Context, project, repo string) (forge.Repo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failing("RepoInfo", project, repo); err != nil {
		return forge.Repo{}, err
	}
	r, err := f.repo(project, repo)
	if err != nil {
		return forge.Repo{}, err
	}
	return r.info(), nil
}

func (f *fakeBB) DefaultBranch(_ context.Context, project, repo string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := f.repo(project, repo); err != nil {
		return "", err
	}
	return "refs/heads/main", nil
}

func (f *fakeBB) BranchHead(ctx context.Context, project, repo, branch string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, _ := forge.ScanFrom(ctx)
	f.headScans = append(f.headScans, id)
	if err := f.failing("BranchHead", project, repo); err != nil {
		return "", false, err
	}
	r, err := f.repo(project, repo)
	if err != nil {
		return "", false, err
	}
	if branch != "main" {
		return "", false, nil
	}
	return r.head, true, nil
}

// ChangedPaths is the diff of the remote's trees at a and b, as the client
// unites the compare endpoint's two directions.
func (f *fakeBB) ChangedPaths(_ context.Context, project, repo, a, b string) ([]string, error) {
	f.mu.Lock()
	f.compares++
	err := f.failing("ChangedPaths", project, repo)
	r, rerr := f.repo(project, repo)
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if rerr != nil {
		return nil, rerr
	}
	out, err := gittest.Run(f.git, r.remote.Bare, nil, nil, "diff", "--name-only", a, b)
	if err != nil {
		return nil, err
	}
	return strings.Fields(out), nil
}

// GitAuthHeader is what addRepo's remotes ask for.
func (f *fakeBB) GitAuthHeader() string { return "Bearer bot-token" }

func (f *fakeBB) compareCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.compares
}

// --- fake model ------------------------------------------------------------

// fakeModel answers the profile with a fixed profile, a scan with one
// finding per shown line marked VULN, a judge with not_critical for every
// candidate asked about, a fix with fixedLine in place of the finding's line.
type fakeModel struct {
	mu sync.Mutex
	// kinds are the schema names of the calls, in order; scanned the files
	// each scan call showed.
	kinds   []string
	scanned [][]string
	// prompts are the user messages of the calls, as kinds has them.
	prompts []string
	// failScans fails that many scan calls before answering again, as
	// failOutcome with failErr when set, else as a gateway error.
	failScans   int
	failOutcome llm.Outcome
	failErr     error
	// failProfiles fails that many profile calls before answering again.
	failProfiles int
	// failJudges fails that many judge calls before answering again.
	failJudges int
	// failFixes fails that many fix calls, as fixOutcome with fixErr, before
	// answering again; garbleFixes answers that many with prose instead of the
	// object.
	failFixes, garbleFixes int
	fixOutcome             llm.Outcome
	fixErr                 error
	// onFix runs before the n-th fix call (1-based) answers.
	onFix func(n int)
	// onScan runs before the n-th scan call (1-based) answers.
	onScan func(n int)
	// onProfile runs before a profile call answers.
	onProfile func()
	// critical makes the judge rate every candidate critical, its evidence
	// as proof; else not critical.
	critical bool
	// minor are the files whose candidates the judge rates not critical all the
	// same; secrets those whose findings are hardcoded secrets.
	minor, secrets []string
	// blind are the files whose VULN lines the scan answers leave out.
	blind []string
	// prices are the cost in nano USD of an answered call, by schema name; a
	// kind not in it is unpriced.
	prices map[string]int64
}

// usd is one dollar in nano USD.
const usd int64 = 1_000_000_000

// setPrice prices the answered calls of the schema.
func (m *fakeModel) setPrice(schema string, nano int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.prices == nil {
		m.prices = map[string]int64{}
	}
	m.prices[schema] = nano
}

var (
	fileHead = regexp.MustCompile(`^## File: (.+)$`)
	numbered = regexp.MustCompile(`^\s*(\d+)  (.*)$`)
	idField  = regexp.MustCompile(`^\{"id":(\d+),`)
)

func (m *fakeModel) Ask(_ context.Context, _, user string, schema llm.Schema) (string, llm.CallCost, llm.Outcome, error) {
	m.mu.Lock()
	m.kinds = append(m.kinds, schema.Name)
	m.prompts = append(m.prompts, user)
	n := m.count(scan.SchemaName)
	fail := false
	if schema.Name == scan.SchemaName && m.failScans > 0 {
		m.failScans--
		fail = true
	}
	if schema.Name == scan.JudgeSchemaName && m.failJudges > 0 {
		m.failJudges--
		fail = true
	}
	if schema.Name == scan.ProfileSchemaName && m.failProfiles > 0 {
		m.failProfiles--
		fail = true
	}
	garble, nthFix := false, 0
	if schema.Name == scan.FixSchemaName {
		nthFix = m.count(scan.FixSchemaName)
		switch {
		case m.failFixes > 0:
			m.failFixes--
			fail = true
		case m.garbleFixes > 0:
			m.garbleFixes--
			garble = true
		}
	}
	onScan, onProfile, onFix, failOutcome, failErr := m.onScan, m.onProfile, m.onFix, m.failOutcome, m.failErr
	price, priced := m.prices[schema.Name]
	m.mu.Unlock()
	if failErr == nil {
		failOutcome, failErr = llm.OutcomeError, errors.New("gateway down")
	}
	cost := llm.CallCost{Answered: true, Profile: "test"}
	if priced {
		cost.NanoUSD = &price
	}
	switch schema.Name {
	case scan.ProfileSchemaName:
		if onProfile != nil {
			onProfile()
		}
		if fail {
			return "", llm.CallCost{}, llm.OutcomeTimedOut, errors.New("profile timed out")
		}
		return mustJSON(map[string]any{"frameworks": []string{"net/http"},
			"auth":       map[string]any{"mechanism": "none", "enforced_by": []string{}, "public_routes": ""},
			"validation": []string{}, "data_stores": []string{}, "notes": ""}), cost, llm.OutcomeOK, nil
	case scan.SchemaName:
		if onScan != nil {
			onScan(n)
		}
		if fail {
			return "", llm.CallCost{}, failOutcome, failErr
		}
		findings, shown := vulnFindings(user)
		m.mu.Lock()
		m.scanned = append(m.scanned, shown)
		findings = slices.DeleteFunc(findings, func(f any) bool {
			return slices.Contains(m.blind, f.(map[string]any)["file"].(string))
		})
		for _, f := range findings {
			if f := f.(map[string]any); slices.Contains(m.secrets, f["file"].(string)) {
				f["category"] = scan.CategoryHardcodedSecret
			}
		}
		m.mu.Unlock()
		return mustJSON(map[string]any{"findings": findings}), cost, llm.OutcomeOK, nil
	case scan.JudgeSchemaName:
		if fail {
			return "", llm.CallCost{}, llm.OutcomeTimedOut, errors.New("judge timed out")
		}
		var verdicts []any
		for _, line := range strings.Split(user, "\n") {
			if g := idField.FindStringSubmatch(line); g != nil {
				id, _ := strconv.Atoi(g[1])
				v := map[string]any{"id": id, "verdict": scan.VerdictNotCritical, "reason": "limited_impact",
					"proof": []string{}}
				var cand struct {
					File     string
					Evidence []string
				}
				if m.critical && json.Unmarshal([]byte(line), &cand) == nil && !slices.Contains(m.minor, cand.File) {
					v = map[string]any{"id": id, "verdict": scan.VerdictCritical, "reason": "critical",
						"proof": cand.Evidence}
				}
				verdicts = append(verdicts, v)
			}
		}
		return mustJSON(map[string]any{"verdicts": verdicts, "needs": []any{}}), cost, llm.OutcomeOK, nil
	case scan.FixSchemaName:
		if onFix != nil {
			onFix(nthFix)
		}
		if fail {
			return "", llm.CallCost{}, m.fixOutcome, m.fixErr
		}
		if garble {
			return "I cannot help with that.", cost, llm.OutcomeOK, nil
		}
		for line := range strings.Lines(user) {
			var f struct {
				File string
				Line int
			}
			if strings.HasPrefix(line, `{"file":`) && json.Unmarshal([]byte(line), &f) == nil {
				return mustJSON(map[string]any{"line": f.Line, "end_line": f.Line, "replacement": fixedLine,
					"hint": fixHint}), cost, llm.OutcomeOK, nil
			}
		}
		return "", cost, llm.OutcomeError, errors.New("no finding in the fix prompt")
	}
	return "", llm.CallCost{}, llm.OutcomeError, fmt.Errorf("unknown schema %s", schema.Name)
}

// The fix answer's texts.
const (
	fixedLine = "\treturn bind(input)"
	fixHint   = "Bind the input as a parameter."
)

// count is the calls of kind so far; m.mu held.
func (m *fakeModel) count(kind string) int {
	n := 0
	for _, k := range m.kinds {
		if k == kind {
			n++
		}
	}
	return n
}

func (m *fakeModel) calls(kind string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.count(kind)
}

func (m *fakeModel) scannedFiles() [][]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.scanned)
}

// vulnFindings reads the files a scan prompt shows and reports every line
// marked VULN, quoting it.
func vulnFindings(prompt string) ([]any, []string) {
	findings := []any{}
	var shown []string
	file := ""
	for _, line := range strings.Split(prompt, "\n") {
		if g := fileHead.FindStringSubmatch(line); g != nil {
			file = g[1]
			shown = append(shown, file)
			continue
		}
		g := numbered.FindStringSubmatch(line)
		if g == nil || file == "" || !strings.Contains(g[2], "VULN") {
			continue
		}
		n, _ := strconv.Atoi(g[1])
		findings = append(findings, map[string]any{
			"file": file, "line": n, "end_line": n, "category": "injection",
			"headline": "SQL built from input", "explanation": "input is concatenated", "attack": "any input",
			"evidence": []string{strings.TrimSpace(g[2])}, "related": []string{},
		})
	}
	return findings, shown
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// --- fake reporter ---------------------------------------------------------

// fakeReporter counts its calls; one that succeeds marks the findings the
// scan's repo has to post reported, as report.Report does, so the runner sees it settled.
type fakeReporter struct {
	mu      sync.Mutex
	db      *sql.DB
	reports map[int64]int
	// err fails every report, with errRes as its result.
	err    error
	errRes report.Result
	// prClosed, when set, is the state a repo's live PR row is closed with on
	// Settle (store.PRDeclined, …; "" keeps it live) or the error Bitbucket
	// answered; nil keeps every live PR live.
	prClosed func(project, repo string) (string, error)
	settles  int
	// prState, when set, is Bitbucket's state of a repo's declined report PR
	// (OPEN when reopened) or its error, as Reopened asks it; nil keeps every
	// declined PR declined. reopenAsks counts the questions.
	prState    func(project, repo string) (string, error)
	reopenAsks int
	// capped, while not empty, are the results of the next reports, one
	// each, as of a report the comment cap stopped: nothing is marked
	// reported, so the scan stays unsettled. One with Opened asks the gate
	// first: let through, it closes the repo's live row as declined (the
	// team closed the full PR) and writes an open row stamped now; held
	// back, it opens nothing and leaves its findings. opened counts the rows
	// written per scan.
	capped []report.Result
	opened map[int64]int
	now    func() time.Time
}

var (
	_ Settler  = (*report.Reporter)(nil)
	_ Reopener = (*report.Reporter)(nil)
)

// Reopened is report.Reopened on the fake's Bitbucket answer.
func (f *fakeReporter) Reopened(ctx context.Context, tm *config.Team, project, repo string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, err := store.LatestPR(ctx, f.db, tm.Slug, project, repo)
	if err != nil || p == nil || p.State != store.PRDeclined {
		return false, err
	}
	f.reopenAsks++
	if f.prState == nil {
		return false, nil
	}
	state, err := f.prState(project, repo)
	if err != nil || state != "OPEN" {
		return false, err
	}
	return true, store.SetPRState(ctx, f.db, p.ID, store.PROpen, time.Unix(0, 0))
}

func (f *fakeReporter) reopenCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reopenAsks
}

func (f *fakeReporter) Settle(ctx context.Context, tm *config.Team, project, repo string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.settles++
	p, err := store.LivePR(ctx, f.db, tm.Slug, project, repo)
	if err != nil || p == nil {
		return false, err
	}
	if f.prClosed == nil {
		return true, nil
	}
	state, err := f.prClosed(project, repo)
	if err != nil || state == "" {
		return true, err
	}
	return false, store.SetPRState(ctx, f.db, p.ID, state, time.Unix(0, 0))
}

func (f *fakeReporter) settleCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.settles
}

func (f *fakeReporter) Report(ctx context.Context, _ *config.Team, scanID int64, mayOpen report.Gate) (report.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reports[scanID]++
	if id, _ := forge.ScanFrom(ctx); id != scanID {
		return report.Result{}, fmt.Errorf("report of scan %d under a context of scan %d", scanID, id)
	}
	if f.err != nil {
		return f.errRes, f.err
	}
	if len(f.capped) > 0 {
		res := f.capped[0]
		f.capped = f.capped[1:]
		if !res.Opened {
			return res, nil
		}
		if mayOpen != nil && !mayOpen(ctx) {
			return report.Result{Left: res.Posted + res.Linked + res.Left}, nil
		}
		return res, f.openPR(ctx, scanID)
	}
	s, err := store.GetScan(ctx, f.db, scanID)
	if err != nil || s == nil {
		return report.Result{}, cmp.Or(err, fmt.Errorf("scan %d not found", scanID))
	}
	fs, err := store.UnreportedCritical(ctx, f.db, s.TeamSlug, s.Project, s.Repo, s.CommitID)
	if err != nil {
		return report.Result{}, err
	}
	for _, fd := range fs {
		if err := store.MarkReported(ctx, f.db, fd.ID, 0, fd.ID, f.now()); err != nil {
			return report.Result{}, err
		}
	}
	return report.Result{Posted: len(fs)}, nil
}

// openPR writes an open report PR row for the scan's repo, a live one
// closed as declined before; f.mu held.
func (f *fakeReporter) openPR(ctx context.Context, scanID int64) error {
	s, err := store.GetScan(ctx, f.db, scanID)
	if err != nil || s == nil {
		return cmp.Or(err, fmt.Errorf("scan %d not found", scanID))
	}
	now := f.now()
	if live, err := store.LivePR(ctx, f.db, s.TeamSlug, s.Project, s.Repo); err != nil {
		return err
	} else if live != nil {
		if err := store.SetPRState(ctx, f.db, live.ID, store.PRDeclined, now); err != nil {
			return err
		}
	}
	id, err := store.InsertPR(ctx, f.db, store.NewPR{TeamSlug: s.TeamSlug, Project: s.Project, Repo: s.Repo,
		Branch: report.BranchPrefix + strconv.FormatInt(scanID, 10), CommitID: s.CommitID}, now)
	if err != nil {
		return err
	}
	f.opened[scanID]++
	return store.SetPROpened(ctx, f.db, id, int(id)+1000, now)
}

func (f *fakeReporter) openedPRs() map[int64]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.opened)
}

func (f *fakeReporter) counts() map[int64]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.reports)
}

// --- fake clock --------------------------------------------------------------

// fakeClock moves a second on every read, so rows written one after the
// other never tie on updated_at; Sleep waits for Advance.
type fakeClock struct {
	mu      sync.Mutex
	now     time.Time
	waiters []*waiter
}

type waiter struct {
	until time.Time
	ch    chan struct{}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(time.Second)
	return c.now
}

func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) bool {
	c.mu.Lock()
	w := &waiter{until: c.now.Add(d), ch: make(chan struct{})}
	c.waiters = append(c.waiters, w)
	c.mu.Unlock()
	select {
	case <-w.ch:
		return true
	case <-ctx.Done():
		return false
	}
}

// Advance moves the clock and wakes every sleeper whose time has come.
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	c.waiters = slices.DeleteFunc(c.waiters, func(w *waiter) bool {
		if !w.until.After(c.now) {
			close(w.ch)
			return true
		}
		return false
	})
}

func (c *fakeClock) sleepers() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.waiters)
}
