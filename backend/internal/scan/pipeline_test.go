package scan_test

import (
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/ship/kit/waittest"
	"github.com/trick77/toolkit/llmwire/llmwiretest"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/files"
	"github.com/trick77/maloney/internal/gitrepo"
	"github.com/trick77/maloney/internal/gitrepo/gittest"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/prompts"
	"github.com/trick77/maloney/internal/scan"
	"github.com/trick77/maloney/internal/store"
	"github.com/trick77/maloney/internal/tokens"
)

// TestMain keeps the developer's and a hook's git settings out of the
// fixture's git.
func TestMain(m *testing.M) {
	gittest.Isolate()
	os.Exit(m.Run())
}

// The fixture: a Go web service whose handler passes a query parameter to a
// helper in another package that concatenates it into SQL.
const (
	handlerPath = "main.go"
	helperPath  = "store/users.go"

	handlerGo = "package main\n" + // 1
		"\n" + // 2
		"import (\n" + // 3
		"\t\"net/http\"\n" + // 4
		"\n" + // 5
		"\t\"example.com/shop/store\"\n" + // 6
		")\n" + // 7
		"\n" + // 8
		"func usersHandler(w http.ResponseWriter, r *http.Request) {\n" + // 9
		"\tname := r.URL.Query().Get(\"name\")\n" + // 10
		"\tstore.FindUser(name)\n" + // 11
		"\tw.WriteHeader(http.StatusOK)\n" + // 12
		"}\n" + // 13
		"\n" + // 14
		"func main() {\n" + // 15
		"\thttp.HandleFunc(\"/users\", usersHandler)\n" + // 16
		"\t_ = http.ListenAndServe(\":8080\", nil)\n" + // 17
		"}\n" // 18
	helperGo = "package store\n" + // 1
		"\n" + // 2
		"import \"database/sql\"\n" + // 3
		"\n" + // 4
		"// DB is the shop's database.\n" + // 5
		"var DB *sql.DB\n" + // 6
		"\n" + // 7
		"// FindUser looks a user up by name.\n" + // 8
		"func FindUser(name string) {\n" + // 9
		"\t_, _ = DB.Query(\"SELECT id FROM users WHERE name = '\" + name + \"'\")\n" + // 10
		"}\n" // 11

	sinkLine   = "_, _ = DB.Query(\"SELECT id FROM users WHERE name = '\" + name + \"'\")"
	sourceLine = "name := r.URL.Query().Get(\"name\")"
	sinkAt     = 10

	team    = "team-a"
	project = "PRJ"
	slug    = "shop"
	day     = "2026-12-14"
)

var fixture = map[string][]byte{
	handlerPath:                      []byte(handlerGo),
	helperPath:                       []byte(helperGo),
	"go.mod":                         []byte("module example.com/shop\n\ngo 1.22\n"),
	"README.md":                      []byte("# shop\n\nLooks users up by name over HTTP.\n"),
	"node_modules/left-pad/index.js": []byte("module.exports = function leftPad(s) { return s }\n"),
	"assets/logo.png":                []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01"),
}

// TestPipeline runs one repository from fetch to verdict: every step real
// but the model, which is llmwiretest's fake behind the real llm.Client.
func TestPipeline(t *testing.T) {
	ctx := waittest.Context(t)

	// 1. A served fixture repository.
	const token = "fixture-token"
	rem := gittest.Serve(t, gittest.Options{Token: token})
	for _, p := range slices.Sorted(maps.Keys(fixture)) {
		rem.Stage(p, fixture[p])
	}
	want := rem.Commit()

	// 2. Fetch, open.
	git := gitrepo.New(gittest.Bin(t), filepath.Join(t.TempDir(), "clones"), 1<<30)
	repo := gitrepo.Repo{Team: team, Project: project, Slug: slug}
	commit, err := git.Fetch(ctx, repo, rem.URL, token, "main")
	if err != nil || commit != want {
		t.Fatalf("Fetch() = %s, %v; want %s", commit, err, want)
	}
	tree, err := git.Open(ctx, repo, commit)
	if err != nil {
		t.Fatalf("Open() err = %v", err)
	}
	t.Cleanup(func() { _ = tree.Close() })

	// 3. The plan: filtered files out, the handler before the helper it
	// imports.
	plan, err := files.Order(ctx, tree)
	if err != nil {
		t.Fatalf("Order() err = %v", err)
	}
	paths := plan.Paths()
	if want := []string{handlerPath, helperPath, "go.mod"}; !slices.Equal(paths, want) {
		t.Fatalf("plan = %v, want %v", paths, want)
	}
	skipped := map[string]string{}
	for _, s := range plan.Skipped {
		skipped[s.Path] = s.Reason
	}
	for p, reason := range map[string]string{
		"node_modules/left-pad/index.js": files.ReasonBuildDir,
		"assets/logo.png":                files.ReasonBinary,
		"README.md":                      files.ReasonDocs,
	} {
		if skipped[p] != reason {
			t.Errorf("skipped %s = %q, want %q", p, skipped[p], reason)
		}
	}
	if f, _ := plan.File(handlerPath); !f.EntryPoint || !slices.Equal(f.Imports, []string{helperPath}) {
		t.Errorf("handler = %+v, want an entry point importing the helper", f)
	}
	if f, _ := plan.File(helperPath); f.EntryPoint || !f.Sink {
		t.Errorf("helper = %+v, want a sink, no entry point", f)
	}

	// 4. Chunks: everything in one, then a budget that forces windows of
	// files, the cursor walking to the end.
	counter, err := tokens.New()
	if err != nil {
		t.Fatal(err)
	}
	cost := chunk.RenderedCost(counter.Count)
	read := chunk.SourceReader(tree)
	total, largest := 0, 0
	for _, p := range paths {
		text, err := read(ctx, p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		c := cost.File(p, text)
		total += c
		largest = max(largest, c)
	}
	whole, err := chunk.Build(ctx, paths, chunk.Cursor{}, total, cost, read, 0)
	if err != nil {
		t.Fatalf("Build() err = %v", err)
	}
	if !whole.Done || whole.Scanned != len(paths) || len(whole.Files) != len(paths) || len(whole.Skipped) != 0 {
		t.Fatalf("one chunk = %+v, want every file, done", whole)
	}
	var walked []string
	cur, n := chunk.Cursor{}, 0
	for {
		n++
		if n > len(paths)+1 {
			t.Fatalf("no end after %d chunks", n-1)
		}
		ch, err := chunk.Build(ctx, paths, cur, largest, cost, read, 0)
		if err != nil {
			t.Fatalf("Build(%+v) err = %v", cur, err)
		}
		for _, f := range ch.Files {
			walked = append(walked, f.Path)
		}
		if ch.Done {
			break
		}
		if ch.Next.Index <= cur.Index {
			t.Fatalf("cursor %+v did not advance from %+v", ch.Next, cur)
		}
		cur = ch.Next
	}
	if n < 2 || !slices.Equal(walked, paths) {
		t.Errorf("small budget: %d chunks over %v, want at least 2 over %v", n, walked, paths)
	}

	// 5. The profile, through the real client against the fake.
	srv := llmwiretest.NewServer(t)
	client, err := llm.New(llm.Options{Model: llmwiretest.ChatModel, ReasoningEffort: llmwiretest.DeepSent,
		Registry: llmwiretest.Registry(), Env: srv.Lookup, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	repoName := project + "/" + slug + " @ " + commit
	shown, err := scan.SelectProfileFiles(ctx, plan, tree, 4000, counter.Count)
	if err != nil {
		t.Fatalf("SelectProfileFiles() err = %v", err)
	}
	var shownPaths []string
	for _, f := range shown {
		shownPaths = append(shownPaths, f.Path)
	}
	if want := []string{"go.mod", handlerPath, "README.md"}; !slices.Equal(shownPaths, want) {
		t.Errorf("profile files = %v, want %v", shownPaths, want)
	}
	srv.SetReply(mustJSON(t, map[string]any{
		"frameworks": []string{"net/http"},
		"auth":       map[string]any{"mechanism": "none", "enforced_by": []string{}, "public_routes": "/users"},
		"validation": []string{}, "data_stores": []string{"database/sql"}, "notes": "One binary, one route.",
	}))
	prof := scan.Profile(ctx, client, scan.ProfileRequest{Prompt: scan.RenderProfilePrompt(prompts.SecurityProfile, repoName, shown)})
	if prof.Outcome != llm.OutcomeOK || prof.JSON == "" || !slices.Equal(prof.Profile.Frameworks, []string{"net/http"}) {
		t.Fatalf("Profile() = %+v", prof)
	}
	profilePrompt, profileSchema := lastCall(t, srv)
	if profileSchema != scan.ProfileSchemaName || !strings.Contains(profilePrompt, repoName) ||
		!strings.Contains(profilePrompt, "## File: go.mod") || !strings.Contains(profilePrompt, "Looks users up by name") {
		t.Errorf("profile call: schema %q, prompt:\n%s", profileSchema, profilePrompt)
	}

	// 6. The scan of the one chunk: a finding in the helper and one quoting a
	// line the file does not hold.
	profileText := scan.RenderProfile(prof.Profile)
	ecosystems := plan.Ecosystems(paths)
	srv.SetReply(mustJSON(t, map[string]any{"findings": []any{
		map[string]any{
			"file": helperPath, "line": sinkAt, "end_line": sinkAt, "category": "injection",
			"headline": "SQL injection in FindUser", "explanation": "name is concatenated into the query",
			"attack": "GET /users?name=' OR '1'='1", "evidence": []string{sinkLine},
			"related": []string{handlerPath, "usersHandler"},
		},
		map[string]any{
			"file": helperPath, "line": sinkAt, "end_line": sinkAt, "category": "injection",
			"headline": "Unbounded delete", "explanation": "deletes every user", "attack": "any",
			"evidence": []string{"_, _ = DB.Exec(\"DELETE FROM users\")"}, "related": []string{},
		},
	}}))
	res := scan.Scan(ctx, client, scan.Request{Prompt: scan.RenderScanPrompt(prompts.SecurityScan, repoName, profileText, ecosystems, whole.Files)})
	if res.Outcome != llm.OutcomeOK || len(res.Findings) != 2 {
		t.Fatalf("Scan() = %+v", res)
	}
	scanPrompt, scanSchema := lastCall(t, srv)
	if scanSchema != scan.SchemaName || !strings.Contains(scanPrompt, prompts.Languages([]files.Ecosystem{files.Go})) ||
		!strings.Contains(scanPrompt, profileText) || !strings.Contains(scanPrompt, "Frameworks: net/http") ||
		!strings.Contains(scanPrompt, "## File: "+helperPath) {
		t.Errorf("scan call: schema %q, prompt:\n%s", scanSchema, scanPrompt)
	}
	ans := scan.Settle(res.Findings, scan.IndexFiles(whole.Files))
	if len(ans.Kept) != 1 || len(ans.Repeats) != 0 || len(ans.Dropped) != 1 {
		t.Fatalf("Settle() = %+v, want one kept, one dropped", ans)
	}
	kept := ans.Kept[0]
	if kept.File != helperPath || kept.Line != sinkAt || kept.Headline != "SQL injection in FindUser" ||
		len(scan.EvidenceHashes(kept)) == 0 {
		t.Errorf("kept = %+v, hashes %v", kept, scan.EvidenceHashes(kept))
	}
	if d := ans.Dropped[0]; d.Reason != scan.DropEvidenceNotFound || d.Finding.Headline != "Unbounded delete" {
		t.Errorf("dropped = %+v, want the unbounded delete for %s", d, scan.DropEvidenceNotFound)
	}

	// 7. Stored: the scan, its calls, its findings, its profile.
	db, err := store.Open(filepath.Join(t.TempDir(), "maloney.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := store.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	// store has no insert for a scan row yet: the runner will own it.
	row, err := db.ExecContext(ctx, `INSERT INTO scans (team_slug, project_key, repo_slug, branch, commit_id, status,
		order_hash, files_total) VALUES (?, ?, ?, 'main', ?, ?, ?, ?)`,
		team, project, slug, commit, store.ScanRunning, plan.Hash(), len(paths))
	if err != nil {
		t.Fatal(err)
	}
	scanID, err := row.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetRepoProfile(ctx, db, scanID, prof.JSON); err != nil {
		t.Fatal(err)
	}
	callSite := store.CallSite{TeamSlug: team, Project: project, Repo: slug, ScanID: &scanID, Day: day}
	for _, c := range []struct {
		kind    string
		outcome llm.Outcome
		cost    llm.CallCost
	}{{store.CallProfile, prof.Outcome, prof.Cost}, {store.CallScan, res.Outcome, res.Cost}} {
		site := callSite
		site.Kind = c.kind
		if _, err := store.InsertCall(ctx, db, store.CallOf(site, c.outcome, c.cost)); err != nil {
			t.Fatal(err)
		}
	}
	site := store.FindingSite{ScanID: scanID, TeamSlug: team, Project: project, Repo: slug, Day: day}
	ids, err := store.InsertAnswer(ctx, db, site, ans)
	if err != nil || len(ids.Kept) != 1 || len(ids.Dropped) != 1 {
		t.Fatalf("InsertAnswer() = %+v, %v", ids, err)
	}

	// Judge candidates from what is stored: the unjudged rows, the profile
	// as the scan row holds it.
	rows, err := store.FileFindings(ctx, db, team, project, slug, helperPath)
	if err != nil {
		t.Fatal(err)
	}
	var cands []scan.Candidate
	var candRows []int64
	for _, r := range rows {
		if r.Status != store.FindingUnjudged {
			continue
		}
		candRows = append(candRows, r.ID)
		cands = append(cands, scan.Candidate{ID: len(cands) + 1, Finding: scan.Finding{
			File: r.File, Line: r.Line, EndLine: r.EndLine, Category: r.Category, Headline: r.Headline,
			Explanation: r.Explanation, Attack: r.Attack, Evidence: r.Evidence, Related: r.Related,
		}})
	}
	if len(cands) != 1 || candRows[0] != ids.Kept[0] || !slices.Equal(rows[0].EvidenceHashes, scan.EvidenceHashes(kept)) {
		t.Fatalf("candidates = %+v from rows %+v", cands, rows)
	}
	var storedProfile string
	if err := db.QueryRowContext(ctx, `SELECT repo_profile FROM scans WHERE id = ?`, scanID).Scan(&storedProfile); err != nil {
		t.Fatal(err)
	}
	judgeProfile, ok := scan.ParseProfile(storedProfile)
	if !ok || scan.RenderProfile(judgeProfile) != profileText {
		t.Fatalf("stored profile %q does not read back as the scan's", storedProfile)
	}
	if got := plan.Resolve(cands[0].Finding.Related, helperPath); !slices.Equal(got, []string{handlerPath}) {
		t.Fatalf("Resolve(related) = %v, want the handler", got)
	}

	// 8. The judge: critical, its proof quoting the source and the sink.
	srv.SetReply(mustJSON(t, map[string]any{
		"verdicts": []any{map[string]any{"id": cands[0].ID, "verdict": scan.VerdictCritical, "reason": "critical",
			"proof": []string{sourceLine, sinkLine}}},
		"needs": []any{},
	}))
	run := scan.Judge(ctx, scan.JudgeDeps{Asker: client, Plan: plan, Read: read, Count: counter.Count},
		scan.JudgeRequest{Candidates: cands, Profile: scan.RenderProfile(judgeProfile),
			Ecosystems: plan.Ecosystems([]string{helperPath, handlerPath}), Budget: 8000})
	if run.Err != nil || len(run.NotShown) != 0 || len(run.Calls) != 1 || len(run.Judged) != 1 {
		t.Fatalf("Judge() = %+v", run)
	}
	if c := run.Calls[0]; c.Outcome != llm.OutcomeOK || !slices.Equal(c.Files, []string{helperPath, handlerPath}) {
		t.Errorf("judge call = %+v, want both files shown", c)
	}
	j := run.Judged[0]
	if !j.Judged || j.Verdict != scan.VerdictCritical || j.Reason != "critical" {
		t.Fatalf("verdict = %+v, want critical with its proof found", j)
	}
	judgePrompt, judgeSchema := lastCall(t, srv)
	if judgeSchema != scan.JudgeSchemaName || !strings.Contains(judgePrompt, scan.RenderCandidates(cands)) ||
		!strings.Contains(judgePrompt, "## File: "+helperPath) || !strings.Contains(judgePrompt, "## File: "+handlerPath) ||
		!strings.Contains(judgePrompt, sourceLine) || !strings.Contains(judgePrompt, profileText) {
		t.Errorf("judge call: schema %q, prompt:\n%s", judgeSchema, judgePrompt)
	}
	for _, c := range run.Calls {
		s := callSite
		s.Kind, s.Round = store.CallJudge, c.Round
		if _, err := store.InsertCall(ctx, db, store.CallOf(s, c.Outcome, c.Cost)); err != nil {
			t.Fatal(err)
		}
	}
	v, ok := store.VerdictOf(candRows[0], j)
	if !ok {
		t.Fatal("VerdictOf() = no verdict")
	}
	if err := store.SetVerdicts(ctx, db, []store.Verdict{v}); err != nil {
		t.Fatal(err)
	}

	rows, err = store.FileFindings(ctx, db, team, project, slug, helperPath)
	if err != nil {
		t.Fatal(err)
	}
	statuses := map[int64]string{}
	for _, r := range rows {
		statuses[r.ID] = r.Status
		if r.ID == candRows[0] && (r.JudgeReason == nil || *r.JudgeReason != "critical" ||
			!slices.Equal(r.Proof, []string{sourceLine, sinkLine})) {
			t.Errorf("judged row = %+v", r)
		}
	}
	if statuses[ids.Kept[0]] != store.FindingCritical || statuses[ids.Dropped[0]] != store.FindingDroppedValidation {
		t.Errorf("statuses = %v, want %d critical and %d dropped", statuses, ids.Kept[0], ids.Dropped[0])
	}
	var kinds []string
	krows, err := db.QueryContext(ctx, `SELECT kind || ':' || outcome || ':' || round FROM calls WHERE scan_id = ? ORDER BY id`, scanID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = krows.Close() }()
	for krows.Next() {
		var k string
		if err := krows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		kinds = append(kinds, k)
	}
	if err := krows.Err(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"profile:ok:0", "scan:ok:0", "judge:ok:1"}; !slices.Equal(kinds, want) {
		t.Errorf("calls = %v, want %v", kinds, want)
	}
	if got := len(srv.Requests()); got != 3 {
		t.Errorf("model calls = %d, want 3", got)
	}
}

// lastCall is the fake's latest request: its user message and the name of
// the JSON schema it carried.
func lastCall(t *testing.T, srv *llmwiretest.Server) (prompt, schema string) {
	t.Helper()
	body := srv.Last().Body
	msgs, _ := body["messages"].([]any)
	if len(msgs) != 2 {
		t.Fatalf("messages = %v, want system and user", msgs)
	}
	sys, _ := msgs[0].(map[string]any)
	user, _ := msgs[1].(map[string]any)
	if sys["content"] != scan.SystemMessage {
		t.Errorf("system message = %v", sys["content"])
	}
	prompt, _ = user["content"].(string)
	rf, _ := body["response_format"].(map[string]any)
	js, _ := rf["json_schema"].(map[string]any)
	if js["strict"] != true {
		t.Errorf("response_format = %v, want a strict schema", rf)
	}
	schema, _ = js["name"].(string)
	return prompt, schema
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
