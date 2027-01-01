package store

import (
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
)

func i64(n int64) *int64 { return &n }

func TestInsertCall(t *testing.T) {
	db := openTestDB(t)
	scanID := int64(4)
	site := CallSite{TeamSlug: "a", Project: "P", Repo: "r", ScanID: &scanID, Day: "2026-12-14", Kind: CallJudge, Round: 2}
	cost := llm.CallCost{
		Answered: true, Profile: "mimo-v2.6-pro", Deployment: "mimo/mimo-v2.6-pro", ReasoningSent: "high",
		FinishReason: "stop", CallID: "c1", GatewayVersion: "1.80",
		InputTokens: i64(100), InputUncachedTokens: i64(10), CacheReadTokens: i64(90), CacheWriteTokens: i64(0),
		OutputTokens: i64(50), ReasoningTokens: i64(30),
		NanoUSD: i64(1234), CostInputNanoUSD: i64(1), CostCacheReadNanoUSD: i64(2), CostCacheWriteNanoUSD: i64(3),
		CostOutputNanoUSD: i64(4), CostReasoningNanoUSD: i64(5), CostToolUsageNanoUSD: i64(6), KeySpendNanoUSD: i64(7),
		Headers: 1500 * time.Millisecond, Total: 9 * time.Second, Warnings: []string{"coerced x: y"},
	}
	id, err := InsertCall(t.Context(), db, CallOf(site, llm.OutcomeOK, cost))
	if err != nil {
		t.Fatal(err)
	}
	var (
		team, kind, outcome, day, profile, deployment, reasoning, finish, callID, version, warnings, created string
		round                                                                                                int
		sid, in, unc, cr, cw, out, rsn, nano, ci, ccr, ccw, co, crs, ctu, ks, hms, tms                       int64
	)
	err = db.QueryRow(`SELECT team_slug, kind, outcome, day, round, scan_id, profile, deployment, reasoning_sent,
		finish_reason, call_id, litellm_version, input_tokens, input_uncached_tokens, cache_read_tokens,
		cache_write_tokens, output_tokens, reasoning_tokens, cost_nano_usd, cost_input_nano_usd,
		cost_cache_read_nano_usd, cost_cache_write_nano_usd, cost_output_nano_usd, cost_reasoning_nano_usd,
		cost_tool_usage_nano_usd, key_spend_nano_usd, headers_ms, total_ms, warnings, created_at
		FROM calls WHERE id = ?`, id).Scan(&team, &kind, &outcome, &day, &round, &sid, &profile, &deployment,
		&reasoning, &finish, &callID, &version, &in, &unc, &cr, &cw, &out, &rsn, &nano, &ci, &ccr, &ccw, &co,
		&crs, &ctu, &ks, &hms, &tms, &warnings, &created)
	if err != nil {
		t.Fatal(err)
	}
	if team != "a" || kind != CallJudge || outcome != "ok" || day != "2026-12-14" || round != 2 || sid != 4 ||
		profile != "mimo-v2.6-pro" || deployment != "mimo/mimo-v2.6-pro" || reasoning != "high" || finish != "stop" ||
		callID != "c1" || version != "1.80" {
		t.Errorf("row = %s %s %s %s %d %d %s %s %s %s %s %s", team, kind, outcome, day, round, sid, profile,
			deployment, reasoning, finish, callID, version)
	}
	if in != 100 || unc != 10 || cr != 90 || cw != 0 || out != 50 || rsn != 30 || nano != 1234 || ci != 1 ||
		ccr != 2 || ccw != 3 || co != 4 || crs != 5 || ctu != 6 || ks != 7 || hms != 1500 || tms != 9000 {
		t.Errorf("figures = %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d", in, unc, cr, cw, out, rsn, nano, ci,
			ccr, ccw, co, crs, ctu, ks, hms, tms)
	}
	if warnings != `["coerced x: y"]` {
		t.Errorf("warnings = %s", warnings)
	}
	if _, err := parseTime("created_at", created); err != nil {
		t.Error(err)
	}
}

// An unanswered call stores a NULL profile and NULL figures, never zeros.
func TestInsertCallUnanswered(t *testing.T) {
	db := openTestDB(t)
	site := CallSite{TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-14", Kind: CallScan}
	id, err := InsertCall(t.Context(), db, CallOf(site, llm.OutcomeTimedOut, llm.CallCost{Profile: "m"}))
	if err != nil {
		t.Fatal(err)
	}
	var profile, cost, scanID, ms *int64
	var outcome, warnings string
	if err := db.QueryRow(`SELECT profile, cost_nano_usd, scan_id, total_ms, outcome, warnings FROM calls WHERE id = ?`, id).
		Scan(&profile, &cost, &scanID, &ms, &outcome, &warnings); err != nil {
		t.Fatal(err)
	}
	if profile != nil || cost != nil || scanID != nil || ms != nil || outcome != "timed_out" || warnings != "[]" {
		t.Errorf("row = %v %v %v %v %s %s", profile, cost, scanID, ms, outcome, warnings)
	}
	if _, err := InsertCall(t.Context(), db, CallOf(CallSite{Kind: "agent", Day: "2026-12-14"}, llm.OutcomeOK, llm.CallCost{})); err == nil {
		t.Error("an unknown kind was stored")
	}
}

func answerFiles() []chunk.File {
	return []chunk.File{{Path: "api/orders.go", Content: "func Get(w http.ResponseWriter, r *http.Request) {\n" +
		"\tid := r.PathValue(\"id\")\n" +
		"\torder := db.Order(id)\n" +
		"\tjson.NewEncoder(w).Encode(order)\n" +
		"}\n"}}
}

func idor(category string, line int, evidence ...string) scan.Finding {
	return scan.Finding{File: "api/orders.go", Line: line, EndLine: line, Category: category,
		Headline: "Any order by id", Explanation: "no owner check", Attack: "GET /orders/2", Evidence: evidence}
}

func TestInsertAnswerAndList(t *testing.T) {
	db := openTestDB(t)
	leaky := idor("injection", 2, "id := r.PathValue(\"id\")")
	leaky.Explanation = "uses token=ghp_abcdefghijklmnopqrstuvwxyz0123"
	ans := scan.Settle([]scan.Finding{
		idor("auth_bypass", 3, "order := db.Order(id)"),
		idor("data_exposure", 4, "json.NewEncoder(w).Encode(order)", "  order := db.Order(id)"),
		idor("hardcoded_secret", 2, "nowhere()"),
		leaky,
	}, scan.IndexFiles(answerFiles()))
	site := FindingSite{ScanID: 1, TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-14"}
	ids, err := InsertAnswer(t.Context(), db, site, ans)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids.Kept) != 1 || len(ids.Repeats) != 1 || len(ids.Dropped) != 2 {
		t.Fatalf("ids = %+v", ids)
	}
	// Another team's row and another file's never show up.
	if _, err := InsertAnswer(t.Context(), db, FindingSite{ScanID: 2, TeamSlug: "b", Project: "P", Repo: "r", Day: "2026-12-14"},
		scan.Answer{Kept: []scan.Finding{idor("xss", 3, "order := db.Order(id)")}}); err != nil {
		t.Fatal(err)
	}

	got, err := FileFindings(t.Context(), db, "a", "P", "r", "api/orders.go")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("listed %d findings, want 4", len(got))
	}
	kept, rep, drop := got[0], got[1], got[2]
	// Dropped for the secret in its text: the row says it carries one,
	// though neither its category nor its evidence does.
	if leak := got[3]; *leak.DropReason != scan.DropSecretInText || !leak.HasSecret || scan.HasSecret(leaky) {
		t.Errorf("secret-in-text drop = %+v", leak)
	}
	if kept.ID != ids.Kept[0] || kept.Status != FindingUnjudged || kept.RepeatOf != nil || kept.DropReason != nil ||
		kept.HasSecret || len(kept.Fingerprint) != 64 || kept.Day != "2026-12-14" || kept.CreatedAt.IsZero() {
		t.Errorf("kept = %+v", kept)
	}
	if !slices.Equal(kept.EvidenceHashes, scan.EvidenceHashes(ans.Kept[0])) || !slices.Equal(kept.Evidence, ans.Kept[0].Evidence) {
		t.Errorf("kept evidence = %v / %v", kept.Evidence, kept.EvidenceHashes)
	}
	if rep.Status != FindingRepeat || rep.RepeatOf == nil || *rep.RepeatOf != kept.ID || rep.Category != "data_exposure" {
		t.Errorf("repeat = %+v", rep)
	}
	if drop.Status != FindingDroppedValidation || drop.DropReason == nil || *drop.DropReason != scan.DropEvidenceNotFound ||
		!drop.HasSecret || drop.Evidence[0] != "nowhere()" || drop.Proof == nil {
		t.Errorf("dropped = %+v", drop)
	}
	matches := scan.MatchKnown([]scan.Finding{idor("injection", 3, "order := db.Order(id)")}, KnownFindings(got))
	if !slices.Equal(matches[0], []int64{kept.ID, rep.ID}) {
		t.Errorf("matches = %v", matches)
	}
	if none, err := FileFindings(t.Context(), db, "a", "P", "r", "other.go"); err != nil || len(none) != 0 {
		t.Errorf("other file: %v, %v", none, err)
	}
}

func TestInsertAnswerRefusesABadRepeat(t *testing.T) {
	db := openTestDB(t)
	_, err := InsertAnswer(t.Context(), db, FindingSite{ScanID: 1, TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-14"},
		scan.Answer{Repeats: []scan.Repeat{{Finding: idor("xss", 1, "x"), Of: 0}}})
	if err == nil {
		t.Fatal("a repeat of nothing was stored")
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM findings`).Scan(&n); err != nil || n != 0 {
		t.Errorf("rows = %d, %v: the transaction was not rolled back", n, err)
	}
}

func TestInsertFindingsRoundTrip(t *testing.T) {
	db := openTestDB(t)
	at := time.Date(2026, 12, 14, 9, 30, 0, 0, time.UTC)
	reason := "critical"
	f := Finding{ScanID: 1, TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-14", File: "a.go", Line: 1, EndLine: 2,
		Category: "xss", Headline: "h", Explanation: "e", Attack: "x", Fingerprint: "fp", Status: FindingCritical,
		JudgeReason: &reason, Proof: []string{"p1", "p2"}, ScanPRID: i64(3), CommentID: i64(44), ReportedAt: &at}
	ids, err := InsertFindings(t.Context(), db, []Finding{f, f})
	if err != nil || len(ids) != 2 || ids[1] != ids[0]+1 {
		t.Fatalf("ids = %v, %v", ids, err)
	}
	got, err := FileFindings(t.Context(), db, "a", "P", "r", "a.go")
	if err != nil || len(got) != 2 {
		t.Fatalf("got %v, %v", got, err)
	}
	g := got[0]
	if g.ReportedAt == nil || !g.ReportedAt.Equal(at) || *g.JudgeReason != "critical" || !slices.Equal(g.Proof, f.Proof) ||
		*g.ScanPRID != 3 || *g.CommentID != 44 || g.Evidence == nil || len(g.Evidence) != 0 {
		t.Errorf("round trip = %+v", g)
	}
	bad := f
	bad.Status = "maybe"
	if _, err := InsertFindings(t.Context(), db, []Finding{f, bad}); err == nil {
		t.Error("an unknown status was stored")
	}
	if got, _ := FileFindings(t.Context(), db, "a", "P", "r", "a.go"); len(got) != 2 {
		t.Errorf("a failed batch left %d rows, want the 2 before it", len(got))
	}
}

// fixOf are the finding's fix columns as stored.
func fixOf(t *testing.T, db *sql.DB, id int64) (status, reason *string, line, endLine *int, replacement, hint *string) {
	t.Helper()
	if err := db.QueryRow(`SELECT fix_status, fix_reason, fix_line, fix_end_line, fix_replacement, fix_hint
		FROM findings WHERE id = ?`, id).Scan(&status, &reason, &line, &endLine, &replacement, &hint); err != nil {
		t.Fatal(err)
	}
	return status, reason, line, endLine, replacement, hint
}

// Asked for a fix are the scan's own critical findings without a fix status,
// has_secret or not, oldest first.
func TestFixCandidates(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	critical := Finding{ScanID: 1, TeamSlug: "a", Project: "P", Repo: "r", Day: "2026-12-14", File: "a.go", Line: 1,
		EndLine: 2, Category: "xss", Headline: "h", Explanation: "e", Attack: "x", Fingerprint: "fp",
		Status: FindingCritical}
	with := func(change func(*Finding)) Finding {
		f := critical
		change(&f)
		return f
	}
	ids, err := InsertFindings(ctx, db, []Finding{
		critical,
		with(func(f *Finding) { f.Status, f.RepeatOf = FindingRepeat, i64(1) }),
		with(func(f *Finding) { f.Status = FindingNotCritical }),
		with(func(f *Finding) { f.Status = FindingMuted }),
		with(func(f *Finding) { f.Status = FindingUnjudged }),
		with(func(f *Finding) { f.ScanID = 2 }),
		with(func(f *Finding) { f.HasSecret = true }),
		critical, // gets a fix status below
		critical,
	})
	if err != nil {
		t.Fatal(err)
	}
	exec(t, db, `UPDATE findings SET fix_status = 'failed' WHERE id = ?`, ids[7])
	want := []int64{ids[0], ids[6], ids[8]}
	if got, err := FixCandidates(ctx, db, 1); err != nil || !slices.Equal(findingIDs(got), want) {
		t.Errorf("candidates = %v, %v; want %v", findingIDs(got), err, want)
	}
}

// Every fix call of the scan counts, failed ones too; no other kind, no other
// scan's, and none an earlier scan with the same id left behind.
func TestFixCalls(t *testing.T) {
	db := openTestDB(t)
	ctx := t.Context()
	id, err := InsertScan(ctx, db, newScan("a", "r", "c1"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := FixCalls(ctx, db, id); err != nil || n != 0 {
		t.Errorf("before any call = %d, %v", n, err)
	}
	other := id + 1
	statsCall(t, db, t0, Call{Kind: CallFix, ScanID: &id})
	statsCall(t, db, t0.Add(time.Hour), Call{Kind: CallFix, ScanID: &id, Outcome: "timed_out"})
	statsCall(t, db, t0, Call{Kind: CallJudge, ScanID: &id, Round: 1})
	statsCall(t, db, t0, Call{Kind: CallFix, ScanID: &other})
	statsCall(t, db, statsBefore, Call{Kind: CallFix, ScanID: &id})
	statsCall(t, db, t0, Call{Kind: CallFix, ScanID: &id, Repo: "gone"})
	if n, err := FixCalls(ctx, db, id); err != nil || n != 2 {
		t.Errorf("fix calls = %d, %v; want 2", n, err)
	}
}

// A fix is stored with its call or not at all, and reads back from every list;
// what it does not have is NULL.
func TestCommitFix(t *testing.T) {
	db, scanID, critical := reportFixture(t)
	ctx := t.Context()
	call := FixCall(CallSite{TeamSlug: "a", Project: "P", Repo: "r", ScanID: &scanID, Day: "2026-12-14"},
		llm.OutcomeOK, llm.CallCost{})
	calls := func(want int) {
		t.Helper()
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM calls WHERE kind = 'fix'`).Scan(&n); err != nil || n != want {
			t.Errorf("fix calls stored = %d, %v; want %d", n, err, want)
		}
	}

	if err := CommitFix(ctx, db, call, critical[0], FindingFix{Status: "applied"}); err == nil {
		t.Error("an unknown status was stored")
	}
	calls(0)
	bad := call
	bad.Kind = "agent"
	if err := CommitFix(ctx, db, bad, critical[0], FindingFix{Status: FixNone}); err == nil {
		t.Error("an unknown call kind was stored")
	}
	if status, _, _, _, _, _ := fixOf(t, db, critical[0]); status != nil {
		t.Errorf("status after two failed commits = %q", *status)
	}

	full := FindingFix{Status: FixProposed, Reason: "why", Line: 3, EndLine: 4, Replacement: "a\nb", Hint: "check it"}
	if err := CommitFix(ctx, db, call, critical[0], full); err != nil {
		t.Fatal(err)
	}
	calls(1)
	check := func(from string, f Finding) {
		t.Helper()
		if f.FixStatus == nil || *f.FixStatus != FixProposed || f.FixReason == nil || *f.FixReason != "why" ||
			f.FixLine != 3 || f.FixEndLine != 4 || f.FixReplacement != "a\nb" || f.FixHint != "check it" {
			t.Errorf("%s: fix = %+v", from, f)
		}
	}
	check("FileFindings", row(t, db, critical[0]))
	listed, err := ListFindings(ctx, db, FindingFilter{Team: "a", Verdicts: []string{FindingCritical}})
	if err != nil || len(listed) != 2 {
		t.Fatalf("listed = %+v, %v", listed, err)
	}
	check("ListFindings", listed[1].Finding)
	if f := listed[0].Finding; f.FixStatus != nil || f.FixReason != nil || f.FixLine != 0 || f.FixHint != "" {
		t.Errorf("a finding never asked for lists %+v", f)
	}

	// A second answer is paid for, so its call is kept, but changes nothing.
	if err := CommitFix(ctx, db, call, critical[0], FindingFix{Status: FixNone}); !errors.Is(err, ErrNotFound) {
		t.Errorf("a second commit = %v, want ErrNotFound", err)
	}
	calls(2)
	check("after a second commit", row(t, db, critical[0]))

	if err := CommitFix(ctx, db, call, critical[1], FindingFix{Status: FixNone}); err != nil {
		t.Fatal(err)
	}
	status, reason, line, endLine, replacement, hint := fixOf(t, db, critical[1])
	if status == nil || *status != FixNone || reason != nil || line != nil || endLine != nil || replacement != nil || hint != nil {
		t.Errorf("empty fix stored as %v %v %v %v %v %v", status, reason, line, endLine, replacement, hint)
	}
}

// A purge frees the ids: a proposal written for a finding that is gone lands on
// no other team's, no other scan's and on none that is not critical now. Its
// call is kept.
func TestFixOfAnotherFinding(t *testing.T) {
	db, scanID, critical := reportFixture(t)
	ctx := t.Context()
	site := CallSite{TeamSlug: "a", Project: "P", Repo: "r", ScanID: &scanID, Day: "2026-12-14"}
	otherScan := scanID + 1
	sites := map[string]func(*CallSite){
		"team":    func(s *CallSite) { s.TeamSlug = "b" },
		"project": func(s *CallSite) { s.Project = "Q" },
		"repo":    func(s *CallSite) { s.Repo = "q" },
		"scan":    func(s *CallSite) { s.ScanID = &otherScan },
		"no scan": func(s *CallSite) { s.ScanID = nil },
		"status":  func(*CallSite) {},
	}
	for name, change := range sites {
		s, id := site, critical[0]
		change(&s)
		if name == "status" {
			id = critical[1]
			exec(t, db, `UPDATE findings SET status = ? WHERE id = ?`, FindingMuted, id)
		}
		if err := CommitFix(ctx, db, FixCall(s, llm.OutcomeOK, llm.CallCost{}), id, FindingFix{Status: FixNone}); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: CommitFix = %v, want ErrNotFound", name, err)
		}
		if err := SkipFix(ctx, db, s, []int64{id}, FixReasonLimit); err != nil {
			t.Errorf("%s: SkipFix = %v", name, err)
		}
		if f := row(t, db, id); f.FixStatus != nil {
			t.Errorf("%s: the fix landed on %+v", name, f)
		}
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM calls WHERE kind = 'fix'`).Scan(&n); err != nil || n != len(sites) {
		t.Errorf("fix calls stored = %d, %v; want %d", n, err, len(sites))
	}
}

func TestSkipFix(t *testing.T) {
	db, scanID, critical := reportFixture(t)
	ctx := t.Context()
	site := CallSite{TeamSlug: "a", Project: "P", Repo: "r", ScanID: &scanID}
	exec(t, db, `UPDATE findings SET fix_status = ?, fix_hint = 'x' WHERE id = ?`, FixHintOnly, critical[0])
	if err := SkipFix(ctx, db, site, nil, FixReasonLimit); err != nil {
		t.Errorf("skipping none: %v", err)
	}
	if got, err := FixCandidates(ctx, db, scanID); err != nil || !slices.Equal(findingIDs(got), critical[1:]) {
		t.Errorf("candidates after skipping none = %v, %v", findingIDs(got), err)
	}
	if err := SkipFix(ctx, db, site, critical, FixReasonDayCost); err != nil {
		t.Fatal(err)
	}
	if f := row(t, db, critical[0]); *f.FixStatus != FixHintOnly || f.FixReason != nil || f.FixHint != "x" {
		t.Errorf("a finding with a fix was skipped: %+v", f)
	}
	if f := row(t, db, critical[1]); f.FixStatus == nil || *f.FixStatus != FixSkipped || *f.FixReason != FixReasonDayCost {
		t.Errorf("skipped = %+v", f)
	}
	if got, err := FixCandidates(ctx, db, scanID); err != nil || len(got) != 0 {
		t.Errorf("candidates left = %v, %v", findingIDs(got), err)
	}
}

func TestMarkFixRejected(t *testing.T) {
	db, _, critical := reportFixture(t)
	ctx := t.Context()
	exec(t, db, `UPDATE findings SET fix_status = ?, fix_line = 3, fix_end_line = 3, fix_replacement = 'r', fix_hint = 'x'
		WHERE id = ?`, FixProposed, critical[0])
	if err := MarkFixRejected(ctx, db, critical[0]); err != nil {
		t.Fatal(err)
	}
	if f := row(t, db, critical[0]); *f.FixStatus != FixProposed || f.FixReason == nil ||
		*f.FixReason != FixReasonCommentRejected || f.FixLine != 3 || f.FixReplacement != "r" || f.FixHint != "x" {
		t.Errorf("rejected = %+v", f)
	}
	if f := row(t, db, critical[1]); f.FixReason != nil {
		t.Errorf("another finding was marked: %+v", f)
	}
	if err := MarkFixRejected(ctx, db, 9999); !errors.Is(err, ErrNotFound) {
		t.Errorf("a missing finding: %v", err)
	}
}

func TestFileMutes(t *testing.T) {
	db := openTestDB(t)
	for _, q := range []string{
		`INSERT INTO mutes (team_slug, project_key, repo_slug, file, evidence_hashes, finding_id, pr_id, comment_id, muted_by)
		 VALUES ('a', 'P', 'r', 'a.go', '["h1","h2"]', 6, 1, 10, 'alice')`,
		`INSERT INTO mutes (team_slug, project_key, repo_slug, file, evidence_hashes, finding_id, pr_id, comment_id, muted_by)
		 VALUES ('b', 'P', 'r', 'a.go', '["h1"]', 7, 1, 11, 'bob')`,
		`INSERT INTO mutes (team_slug, project_key, repo_slug, file, evidence_hashes, finding_id, pr_id, comment_id, muted_by)
		 VALUES ('a', 'P', 'r', 'b.go', '["h1"]', 8, 1, 12, 'bob')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	got, err := FileMutes(t.Context(), db, "a", "P", "r", "a.go")
	if err != nil || len(got) != 1 {
		t.Fatalf("got %v, %v", got, err)
	}
	m := got[0]
	if !slices.Equal(m.EvidenceHashes, []string{"h1", "h2"}) || m.FindingID != 6 || m.PRID != 1 || m.CommentID != 10 ||
		m.MutedBy != "alice" || m.CreatedAt.IsZero() {
		t.Errorf("mute = %+v", m)
	}
	k := KnownMutes(got)
	if len(k) != 1 || k[0].ID != m.ID || k[0].File != "a.go" || len(k[0].Hashes) != 2 {
		t.Errorf("known = %+v", k)
	}
}

// A row whose stored text does not read back is an error, not a zero.
func TestListRefusesBadColumns(t *testing.T) {
	db := openTestDB(t)
	if _, err := db.Exec(`INSERT INTO findings (scan_id, team_slug, project_key, repo_slug, day, file, line, end_line,
		category, headline, explanation, attack, fingerprint, status, created_at)
		VALUES (1, 'a', 'P', 'r', '2026-12-14', 'a.go', 1, 1, 'xss', 'h', 'e', 'x', 'fp', 'unjudged', 'yesterday')`); err != nil {
		t.Fatal(err)
	}
	if _, err := FileFindings(t.Context(), db, "a", "P", "r", "a.go"); err == nil {
		t.Error("a bad created_at read back")
	}
	if _, err := db.Exec(`INSERT INTO mutes (team_slug, project_key, repo_slug, file, evidence_hashes, finding_id, pr_id,
		comment_id, muted_by, created_at) VALUES ('a', 'P', 'r', 'a.go', '[]', 1, 1, 1, 'x', 'never')`); err != nil {
		t.Fatal(err)
	}
	if _, err := FileMutes(t.Context(), db, "a", "P", "r", "a.go"); err == nil {
		t.Error("a bad created_at read back")
	}
	if _, err := parseList("evidence", `{"a":1}`); err == nil {
		t.Error("an object read as a list")
	}
	if p, err := parseTimePtr("reported_at", nil); p != nil || err != nil {
		t.Error("NULL reads as nil")
	}
}
