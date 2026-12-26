package onboarding

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/config"
)

// HasAdmin is not a boolean: only 401/403 are a plain "no". Everything else,
// 404 and every transport failure included, is Bitbucket's fault and aborts
// the whole request.
func TestHasAdmin(t *testing.T) {
	ctx := context.Background()
	target := Target{Project: "PROJ", Repo: "r"}
	cases := []struct {
		name     string
		err      error
		ok       bool
		upstream bool
		msg      string
	}{
		{name: "listing works", ok: true},
		{name: "403", err: statusErr(403, "x")},
		{name: "401", err: statusErr(401, "x")},
		{name: "404 is upstream, not a no", err: statusErr(404, "x"), upstream: true,
			msg: "the forge answered HTTP 404 on PROJ/r"},
		{name: "transport", err: transportErr("dial tcp: timeout"), upstream: true,
			msg: "the forge is unreachable on PROJ/r: dial tcp: timeout"},
	}
	for _, c := range cases {
		admin := &fakeAdmin{hooks: map[string][]map[string]any{"PROJ/r": {}}, hookErr: map[string]error{}}
		if c.err != nil {
			admin.hookErr["PROJ/r"] = c.err
		}
		ok, err := HasAdmin(ctx, admin, target)
		var ue *UpstreamError
		switch {
		case c.upstream:
			if !errors.As(err, &ue) {
				t.Errorf("%s: err = %v, want *UpstreamError", c.name, err)
				continue
			}
			if ue.Error() != c.msg {
				t.Errorf("%s: message = %q, want %q", c.name, ue.Error(), c.msg)
			}
		default:
			if err != nil {
				t.Errorf("%s: unexpected err %v", c.name, err)
			}
			if ok != c.ok {
				t.Errorf("%s: ok = %t, want %t", c.name, ok, c.ok)
			}
		}
	}
}

func claimAdmin() *fakeAdmin {
	return &fakeAdmin{
		hooks:   map[string][]map[string]any{"PROJ": {}, "PROJ/a": {}, "PROJ/b": {}},
		hookErr: map[string]error{},
		repos:   map[string][]string{},
	}
}

func request(admin *fakeAdmin, bot *fakeBot, st *fakeStore, tm *config.Team, opts Options) Request {
	return Request{
		Admin: admin, Bot: bot, Claims: st, Team: tm,
		WebhookURL: webhookURL, Caller: "team:" + team, Opts: opts,
	}
}

// The proven scopes are claimed, then hooked.
func TestClaimAndOnboardClaimsWhatIsProven(t *testing.T) {
	admin := claimAdmin()
	st := &fakeStore{}
	tm := newTeam()
	res, err := ClaimAndOnboard(context.Background(), request(admin, botReading("PROJ"), st, tm, Options{}),
		[]config.ProjectScope{whole("PROJ")})
	if err != nil {
		t.Fatalf("ClaimAndOnboard: %v", err)
	}
	if strings.Join(res.Claimed, ",") != "PROJ" {
		t.Errorf("claimed = %v", res.Claimed)
	}
	if len(res.Results) != 1 || res.Results[0].Status != "ok" || !res.Healthy {
		t.Errorf("results = %+v healthy=%t", res.Results, res.Healthy)
	}
	if len(st.rows) != 1 || st.rows[0].server != server || st.rows[0].by != "team:platform" {
		t.Errorf("rows = %+v", st.rows)
	}
	// The caller's team is never mutated.
	if len(tm.Projects) != 0 {
		t.Errorf("team was mutated: %v", tm.Projects)
	}
	if len(admin.created) != 1 {
		t.Errorf("created %d webhooks, want 1", len(admin.created))
	}
	if res.Text != RenderResults(res.Results) {
		t.Error("text does not match the results")
	}
}

// A target without admin is not claimed and not hooked, and its failed row
// comes first.
func TestClaimAndOnboardFailedRowsComeFirst(t *testing.T) {
	admin := claimAdmin()
	admin.hookErr["PROJ/a"] = statusErr(403, "no")
	st := &fakeStore{}
	res, err := ClaimAndOnboard(context.Background(), request(admin, botReading("PROJ/a", "PROJ/b"), st, newTeam(), Options{}),
		[]config.ProjectScope{repos("PROJ", "a", "b")})
	if err != nil {
		t.Fatalf("ClaimAndOnboard: %v", err)
	}
	if len(res.Results) != 2 {
		t.Fatalf("results = %+v", res.Results)
	}
	first := res.Results[0]
	if first.Status != "failed" || first.Target.Repo != "a" ||
		first.Detail != "no project admin on PROJ/a with this token; not claimed" {
		t.Errorf("first result = %+v, want the unprovable target", first)
	}
	if res.Results[1].Status != "ok" || res.Results[1].Target.Repo != "b" {
		t.Errorf("second result = %+v", res.Results[1])
	}
	// Only the proven repo was claimed.
	if strings.Join(res.Claimed, ",") != "PROJ/b" {
		t.Errorf("claimed = %v, want only PROJ/b", res.Claimed)
	}
	if res.Healthy {
		t.Error("a failed row reported healthy")
	}
}

// Nothing proven: nothing claimed, nothing hooked, an empty claimed list.
func TestClaimAndOnboardNothingProven(t *testing.T) {
	admin := claimAdmin()
	admin.hookErr["PROJ"] = statusErr(401, "no")
	st := &fakeStore{}
	res, err := ClaimAndOnboard(context.Background(), request(admin, botReading(), st, newTeam(), Options{}),
		[]config.ProjectScope{whole("PROJ")})
	if err != nil {
		t.Fatalf("ClaimAndOnboard: %v", err)
	}
	if res.Claimed == nil || len(res.Claimed) != 0 || len(st.rows) != 0 || len(res.Results) != 1 {
		t.Errorf("res = %+v rows = %v", res, st.rows)
	}
	// No scopes at all: an empty, healthy answer.
	res, err = ClaimAndOnboard(context.Background(), request(admin, botReading(), st, newTeam(), Options{}), nil)
	if err != nil || res.Results == nil || len(res.Results) != 0 || !res.Healthy {
		t.Errorf("no scopes: %+v, %v", res, err)
	}
}

// An UpstreamError from the admin proof aborts the whole request: no claim,
// no hook, no partial result.
func TestClaimAndOnboardUpstreamErrorAborts(t *testing.T) {
	admin := claimAdmin()
	admin.hookErr["PROJ/b"] = statusErr(500, "boom")
	st := &fakeStore{}
	_, err := ClaimAndOnboard(context.Background(), request(admin, botReading("PROJ/a", "PROJ/b"), st, newTeam(), Options{}),
		[]config.ProjectScope{repos("PROJ", "a", "b")})
	var ue *UpstreamError
	if !errors.As(err, &ue) {
		t.Fatalf("err = %v, want *UpstreamError", err)
	}
	if len(st.rows) != 0 || len(admin.created) != 0 {
		t.Error("the request wrote something before aborting")
	}
}

// A dry run claims nothing but still hooks against the proven scopes, which
// count as claimed for the ownership check.
func TestClaimAndOnboardDryRunClaimsNothingButReports(t *testing.T) {
	admin := claimAdmin()
	st := &fakeStore{}
	tm := newTeam()
	res, err := ClaimAndOnboard(context.Background(), request(admin, botReading("PROJ"), st, tm, Options{DryRun: true}),
		[]config.ProjectScope{whole("PROJ")})
	if err != nil {
		t.Fatalf("ClaimAndOnboard: %v", err)
	}
	if len(st.rows) != 0 || len(res.Claimed) != 0 {
		t.Errorf("dry run claimed: rows=%v claimed=%v", st.rows, res.Claimed)
	}
	if len(res.Results) != 1 || res.Results[0].Status != "ok" ||
		!strings.HasPrefix(res.Results[0].Detail, "dry-run: ") {
		t.Errorf("results = %+v", res.Results)
	}
	if len(admin.created) != 0 {
		t.Error("dry run wrote to Bitbucket")
	}
	if len(tm.Projects) != 0 {
		t.Errorf("dry run mutated the team: %v", tm.Projects)
	}
}

// Another team's claim on the same server is the store's conflict; it comes
// back unwrapped and nothing is hooked.
func TestClaimAndOnboardSurfacesAStoreConflict(t *testing.T) {
	admin := claimAdmin()
	st := (&fakeStore{}).claimed("payments", "PROJ", "a")
	_, err := ClaimAndOnboard(context.Background(), request(admin, botReading("PROJ"), st, newTeam(), Options{}),
		[]config.ProjectScope{whole("PROJ")})
	var cc *ClaimConflict
	if !errors.As(err, &cc) || cc.OtherTeam != "payments" || cc.Target() != "PROJ" {
		t.Fatalf("err = %v, want the ClaimConflict", err)
	}
	if cc.Error() != "PROJ is claimed by team payments" {
		t.Errorf("message = %q", cc.Error())
	}
	if len(admin.created) != 0 {
		t.Error("a conflicting claim was hooked anyway")
	}
}

// What another team's teams.yaml holds on the same server is refused before
// Bitbucket is asked; the same keys on another server are not a conflict.
func TestClaimAndOnboardRefusesAnotherTeamsYAML(t *testing.T) {
	other := &config.Team{Slug: "payments", Forge: config.Forge{BaseURL: server},
		Projects: []config.ProjectScope{whole("PAY"), repos("CORE", "ledger")}}
	elsewhere := &config.Team{Slug: "web", Forge: config.Forge{BaseURL: "https://other.test"},
		Projects: []config.ProjectScope{whole("PROJ")}}
	cases := []struct {
		scope config.ProjectScope
		want  string
	}{
		{whole("pay"), "pay"},
		{repos("PAY", "x"), "PAY/x"},
		{whole("CORE"), "CORE"},
		{repos("CORE", "billing", "ledger"), "CORE/ledger"},
	}
	for _, c := range cases {
		admin := claimAdmin()
		req := request(admin, botReading(), &fakeStore{}, newTeam(), Options{})
		req.Others = []*config.Team{elsewhere, other}
		_, err := ClaimAndOnboard(context.Background(), req, []config.ProjectScope{c.scope})
		var cc *ClaimConflict
		if !errors.As(err, &cc) || cc.Target() != c.want || cc.OtherTeam != "payments" {
			t.Errorf("%v: err = %v, want a conflict on %s", c.scope, err, c.want)
		}
		if admin.inFlight.Load() != 0 || admin.maxInFlight.Load() != 0 {
			t.Errorf("%v: Bitbucket was asked", c.scope)
		}
	}
	// A repo of a shared project nobody else holds is free, and so is the
	// same key on another server.
	admin := claimAdmin()
	admin.hooks["CORE/billing"] = []map[string]any{}
	req := request(admin, botReading("PROJ"), &fakeStore{}, newTeam(), Options{})
	req.Others = []*config.Team{elsewhere, other}
	if _, err := ClaimAndOnboard(context.Background(), req,
		[]config.ProjectScope{whole("PROJ")}); err != nil {
		t.Errorf("other server: %v", err)
	}
	if _, err := ClaimAndOnboard(context.Background(), req,
		[]config.ProjectScope{repos("CORE", "billing")}); err != nil {
		t.Errorf("free repo: %v", err)
	}
}

// A store failure is returned as is: the HTTP layer answers 500.
func TestClaimAndOnboardStoreFailures(t *testing.T) {
	boom := errors.New("disk I/O error")
	_, err := ClaimAndOnboard(context.Background(),
		request(claimAdmin(), botReading(), &fakeStore{listErr: boom}, newTeam(), Options{}),
		[]config.ProjectScope{whole("PROJ")})
	if !errors.Is(err, boom) {
		t.Errorf("list: err = %v", err)
	}
	_, err = ClaimAndOnboard(context.Background(),
		request(claimAdmin(), botReading(), &fakeStore{addErr: boom}, newTeam(), Options{}),
		[]config.ProjectScope{whole("PROJ")})
	if !errors.Is(err, boom) {
		t.Errorf("add: err = %v", err)
	}
}

// grant-bot is the action the hook step runs under when GrantBot is set.
func TestClaimAndOnboardGrantBotAction(t *testing.T) {
	admin := claimAdmin()
	res, err := ClaimAndOnboard(context.Background(), request(admin, botReading(), &fakeStore{}, newTeam(), Options{GrantBot: true}),
		[]config.ProjectScope{whole("PROJ")})
	if err != nil {
		t.Fatalf("ClaimAndOnboard: %v", err)
	}
	if strings.Join(admin.grants, ",") != "PROJ:maloney-bot:PROJECT_WRITE" {
		t.Errorf("grants = %v", admin.grants)
	}
	if res.Results[0].Status != "ok" {
		t.Errorf("result = %+v", res.Results[0])
	}
}

// The team's earlier claims and teams.yaml stay part of the view: claiming a
// repo next to them leaves their ownership intact.
func TestEffectiveIsTheUnion(t *testing.T) {
	st := (&fakeStore{}).claimed(team, "PROJ", "a").claimed(team, "NEW", "").claimed("payments", "PAY", "")
	tm := newTeam(repos("PROJ", "b"), whole("YAML"))
	eff, err := Effective(context.Background(), st, tm)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := TargetsFor(eff, nil)
	want := []Target{{Project: "PROJ", Repo: "b"}, {Project: "PROJ", Repo: "a"}, {Project: "YAML"}, {Project: "NEW"}}
	if !slices.Equal(got, want) {
		t.Errorf("targets = %v, want %v", got, want)
	}
	if len(tm.Projects) != 2 {
		t.Errorf("team mutated: %v", tm.Projects)
	}
	if _, err := Effective(context.Background(), &fakeStore{listErr: errors.New("x")}, tm); err == nil {
		t.Error("a failed listing was swallowed")
	}
}

func removeAdmin() *fakeAdmin {
	return &fakeAdmin{
		hooks: map[string][]map[string]any{
			"PROJ":   {goodHook(nil)},
			"PROJ/a": {goodHook(map[string]any{"id": float64(11)})},
			"PROJ/b": {goodHook(map[string]any{"id": float64(12)})},
		},
		hookErr: map[string]error{},
	}
}

func repoClaims() *fakeStore {
	return (&fakeStore{}).claimed(team, "PROJ", "a").claimed(team, "PROJ", "b")
}

// A whole-project scope gives up every claim the team holds on that project.
func TestRemoveAndUnclaimWholeScopeCoversRepoClaims(t *testing.T) {
	admin := removeAdmin()
	st := repoClaims()
	st.purgeN = map[string]int{"PROJ/a": 3, "PROJ/b": 4}
	res, err := RemoveAndUnclaim(context.Background(), request(admin, botReading(), st, newTeam(), Options{}),
		[]config.ProjectScope{whole("PROJ")})
	if err != nil {
		t.Fatalf("RemoveAndUnclaim: %v", err)
	}
	if len(res.Results) != 2 {
		t.Fatalf("results = %+v", res.Results)
	}
	for i, want := range []string{
		"webhook removed: id=11; purged 3 scan(s)",
		"webhook removed: id=12; purged 4 scan(s)",
	} {
		if res.Results[i].Detail != want {
			t.Errorf("result %d detail = %q, want %q", i, res.Results[i].Detail, want)
		}
	}
	if res.PurgedScans != 7 {
		t.Errorf("purged = %d, want 7", res.PurgedScans)
	}
	if strings.Join(admin.deleted, ",") != "PROJ/a#11,PROJ/b#12" {
		t.Errorf("deleted = %v", admin.deleted)
	}
	if strings.Join(res.Unclaimed, ",") != "PROJ/a,PROJ/b" || len(st.rows) != 0 {
		t.Errorf("unclaimed = %v, rows left = %v", res.Unclaimed, st.rows)
	}
}

// Purging runs for EVERY hook result, the failed ones included.
func TestRemoveAndUnclaimPurgesEvenAFailedHookRemoval(t *testing.T) {
	admin := removeAdmin()
	admin.deleteFn = func(_, repo string, _ int) error {
		if repo == "b" {
			return statusErr(500, "boom")
		}
		return nil
	}
	st := repoClaims()
	st.purgeN = map[string]int{"PROJ/a": 1, "PROJ/b": 5}
	res, err := RemoveAndUnclaim(context.Background(), request(admin, botReading(), st, newTeam(), Options{}),
		[]config.ProjectScope{whole("PROJ")})
	if err != nil {
		t.Fatalf("RemoveAndUnclaim: %v", err)
	}
	var failedRow *TargetResult
	for i := range res.Results {
		if res.Results[i].Status == "failed" {
			failedRow = &res.Results[i]
		}
	}
	if failedRow == nil {
		t.Fatalf("no failed row in %+v", res.Results)
	}
	if !strings.HasSuffix(failedRow.Detail, "; purged 5 scan(s)") {
		t.Errorf("failed row = %q, want the purge appended", failedRow.Detail)
	}
	if strings.Join(st.purged, ",") != "PROJ/a,PROJ/b" {
		t.Errorf("purged = %v, want both", st.purged)
	}
	if res.PurgedScans != 6 || res.Healthy {
		t.Errorf("purged = %d healthy = %t", res.PurgedScans, res.Healthy)
	}
}

// Without admin on a target nothing is removed, purged or unclaimed for it.
func TestRemoveAndUnclaimNeedsAdmin(t *testing.T) {
	admin := removeAdmin()
	admin.hookErr["PROJ/a"] = statusErr(403, "no")
	st := repoClaims()
	st.purgeN = map[string]int{"PROJ/b": 2}
	res, err := RemoveAndUnclaim(context.Background(), request(admin, botReading(), st, newTeam(), Options{}),
		[]config.ProjectScope{whole("PROJ")})
	if err != nil {
		t.Fatalf("RemoveAndUnclaim: %v", err)
	}
	if res.Results[0].Status != "failed" ||
		res.Results[0].Detail != "no project admin on PROJ/a with this token; not removed" {
		t.Errorf("first result = %+v", res.Results[0])
	}
	if strings.Join(st.purged, ",") != "PROJ/b" {
		t.Errorf("purged = %v, want only PROJ/b", st.purged)
	}
	if strings.Join(res.Unclaimed, ",") != "PROJ/b" {
		t.Errorf("unclaimed = %v, want only PROJ/b", res.Unclaimed)
	}
}

// A dry run counts the scans instead of purging them and gives nothing up.
func TestRemoveAndUnclaimDryRunCountsOnly(t *testing.T) {
	admin := removeAdmin()
	st := (&fakeStore{purgeN: map[string]int{"PROJ": 9}}).claimed(team, "PROJ", "")
	res, err := RemoveAndUnclaim(context.Background(), request(admin, botReading(), st, newTeam(), Options{DryRun: true}),
		[]config.ProjectScope{whole("PROJ")})
	if err != nil {
		t.Fatalf("RemoveAndUnclaim: %v", err)
	}
	want := "dry-run: would remove webhook id=7; dry-run: would purge 9 scan(s)"
	if res.Results[0].Detail != want {
		t.Errorf("detail = %q, want %q", res.Results[0].Detail, want)
	}
	if res.PurgedScans != 9 || strings.Join(st.counted, ",") != "PROJ" {
		t.Errorf("purged = %d counted = %v", res.PurgedScans, st.counted)
	}
	if len(st.purged) != 0 || len(st.removed) != 0 || len(admin.deleted) != 0 || len(st.rows) != 1 {
		t.Errorf("dry run wrote: purged=%v removed=%v deleted=%v", st.purged, st.removed, admin.deleted)
	}
}

// A project the team has no claim on is a NoClaim; one it holds through
// teams.yaml only is a NoClaim saying so; a repo it does not hold is an
// UnknownTarget.
func TestRemoveAndUnclaimRejectsWhatTheTeamCannotGiveUp(t *testing.T) {
	cases := []struct {
		name  string
		tm    *config.Team
		st    *fakeStore
		scope config.ProjectScope
		want  string
	}{
		{"no claim", newTeam(), repoClaims(), whole("OTHER"), "no claim on OTHER"},
		{"yaml project", newTeam(whole("YAML")), repoClaims(), whole("YAML"),
			"YAML is held through teams.yaml; only the maloney admin can drop it"},
		{"yaml repo", newTeam(repos("YAML", "r")), repoClaims(), repos("YAML", "r"),
			"YAML/r is held through teams.yaml; only the maloney admin can drop it"},
		// The project hook and the project-wide purge would take the repo
		// teams.yaml lists along.
		{"whole claim over a yaml repo", newTeam(repos("PROJ", "b")), (&fakeStore{}).claimed(team, "PROJ", ""),
			whole("PROJ"), "PROJ is held through teams.yaml; only the maloney admin can drop it"},
	}
	for _, c := range cases {
		_, err := RemoveAndUnclaim(context.Background(), request(removeAdmin(), botReading(), c.st, c.tm, Options{}),
			[]config.ProjectScope{c.scope})
		var nc *NoClaim
		if !errors.As(err, &nc) || nc.Error() != c.want {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}
	_, err := RemoveAndUnclaim(context.Background(), request(removeAdmin(), botReading(), repoClaims(), newTeam(), Options{}),
		[]config.ProjectScope{repos("PROJ", "zz")})
	var ut *UnknownTarget
	if !errors.As(err, &ut) || !strings.Contains(ut.Error(), "PROJ/zz") {
		t.Fatalf("err = %v, want UnknownTarget naming PROJ/zz", err)
	}
}

// A claim on a target deleted in Bitbucket (404 to the caller and to the
// bot) can be given up: no hook step, the claim and the data still go, the
// row says so. The other targets of the request are removed as usual.
// Claiming keeps failing on a 404.
func TestRemoveAndUnclaimDeletedTarget(t *testing.T) {
	admin := removeAdmin()
	delete(admin.hooks, "PROJ/a")
	st := repoClaims()
	st.purgeN = map[string]int{"PROJ/a": 4, "PROJ/b": 1}
	res, err := RemoveAndUnclaim(context.Background(), request(admin, botReading(), st, newTeam(), Options{DryRun: true}),
		[]config.ProjectScope{whole("PROJ")})
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if res.PurgedScans != 5 || len(st.rows) != 2 || len(admin.deleted) != 0 ||
		!strings.Contains(res.Text, "dry-run: PROJ/a no longer exists on the forge (HTTP 404); would drop the claim; dry-run: would purge 4 scan(s)") {
		t.Errorf("dry run: purged %d rows %v deleted %v\n%s", res.PurgedScans, st.rows, admin.deleted, res.Text)
	}

	res, err = RemoveAndUnclaim(context.Background(), request(admin, botReading(), st, newTeam(), Options{}),
		[]config.ProjectScope{whole("PROJ")})
	if err != nil {
		t.Fatalf("RemoveAndUnclaim: %v", err)
	}
	var gone *TargetResult
	for i := range res.Results {
		if res.Results[i].Target.Repo == "a" {
			gone = &res.Results[i]
		}
	}
	want := "PROJ/a no longer exists on the forge (HTTP 404); its webhook went with it; claim dropped; purged 4 scan(s)"
	if gone == nil || gone.Status != "ok" || gone.Detail != want {
		t.Errorf("gone row = %+v, want %q", gone, want)
	}
	if strings.Join(admin.deleted, ",") != "PROJ/b#12" || strings.Join(res.Unclaimed, ",") != "PROJ/a,PROJ/b" ||
		len(st.rows) != 0 || res.PurgedScans != 5 || !res.Healthy {
		t.Errorf("deleted %v unclaimed %v rows %v purged %d healthy %t",
			admin.deleted, res.Unclaimed, st.rows, res.PurgedScans, res.Healthy)
	}

	_, err = ClaimAndOnboard(context.Background(), request(admin, botReading(), &fakeStore{}, newTeam(), Options{}),
		[]config.ProjectScope{repos("PROJ", "a")})
	var ue *UpstreamError
	if !errors.As(err, &ue) || ue.Status != 404 {
		t.Errorf("claim on a deleted target = %v, want the 404 as *UpstreamError", err)
	}
}

// A 404 to the caller alone is no proof that the target is gone: while the
// bot still reaches it, it is refused like any target without admin, claim
// and scans kept. A bot failure other than a 404 aborts the request.
func TestRemoveAndUnclaimNotFoundForTheCallerOnly(t *testing.T) {
	for _, c := range []struct {
		repo  string
		scope config.ProjectScope
	}{{"a", repos("PROJ", "a")}, {"", whole("PROJ")}} {
		key := hookKey("PROJ", c.repo)
		for _, dry := range []bool{true, false} {
			admin := &fakeAdmin{}
			st := (&fakeStore{purgeN: map[string]int{key: 4}}).claimed(team, "PROJ", c.repo)
			res, err := RemoveAndUnclaim(context.Background(),
				request(admin, botReading(key), st, newTeam(), Options{DryRun: dry}), []config.ProjectScope{c.scope})
			if err != nil {
				t.Fatalf("%s dry=%t: %v", key, dry, err)
			}
			if len(res.Results) != 1 || res.Results[0].Status != "failed" || res.Healthy ||
				res.Results[0].Detail != "no project admin on "+key+" with this token; not removed" {
				t.Errorf("%s dry=%t: results = %+v", key, dry, res.Results)
			}
			if len(st.rows) != 1 || st.unclaims != 0 || len(st.counted) != 0 || len(res.Unclaimed) != 0 || res.PurgedScans != 0 {
				t.Errorf("%s dry=%t: rows %v, unclaims %d, counted %v, result %+v", key, dry, st.rows, st.unclaims, st.counted, res)
			}
		}

		for status, botErr := range map[int]error{500: statusErr(500, "boom"), 401: statusErr(401, "no"), 0: transportErr("timeout")} {
			st := (&fakeStore{}).claimed(team, "PROJ", c.repo)
			_, err := RemoveAndUnclaim(context.Background(),
				request(&fakeAdmin{}, &fakeBot{err: botErr}, st, newTeam(), Options{}), []config.ProjectScope{c.scope})
			var ue *UpstreamError
			if !errors.As(err, &ue) || ue.Status != status || ue.Target != key || len(st.rows) != 1 || st.unclaims != 0 {
				t.Errorf("%s, bot failing with %v: err = %v, rows %v", key, botErr, err, st.rows)
			}
		}
	}
}

// A claim row teams.yaml covers in full can be dropped (a stray row from
// before claims were checked against the team's own block): only the row
// goes, the hook and the scan data stay, Bitbucket is not asked. A key
// differing only in case is the same project.
func TestRemoveAndUnclaimDropsAClaimTeamsYAMLShadows(t *testing.T) {
	cases := []struct {
		name  string
		tm    *config.Team
		st    *fakeStore
		scope config.ProjectScope
		want  []string
	}{
		{"repo claims under a yaml project", newTeam(whole("PROJ")), repoClaims(), whole("PROJ"), []string{"PROJ/a", "PROJ/b"}},
		{"one of them by name", newTeam(whole("PROJ")), repoClaims(), repos("PROJ", "b"), []string{"PROJ/b"}},
		{"repo claim on a yaml repo", newTeam(repos("PROJ", "a")), (&fakeStore{}).claimed(team, "PROJ", "a"),
			repos("PROJ", "a"), []string{"PROJ/a"}},
		{"project claim spelled differently", newTeam(whole("PROJ")), (&fakeStore{}).claimed(team, "proj", ""),
			whole("proj"), []string{"proj"}},
	}
	for _, c := range cases {
		for _, dry := range []bool{true, false} {
			st := &fakeStore{rows: slices.Clone(c.st.rows)}
			admin := removeAdmin()
			res, err := RemoveAndUnclaim(context.Background(), request(admin, botReading(), st, c.tm, Options{DryRun: dry}),
				[]config.ProjectScope{c.scope})
			if err != nil {
				t.Fatalf("%s dry=%t: %v", c.name, dry, err)
			}
			if admin.maxInFlight.Load() != 0 || len(admin.deleted) != 0 || len(st.purged) != 0 || len(st.counted) != 0 {
				t.Errorf("%s dry=%t: hook or data touched: deleted %v purged %v counted %v",
					c.name, dry, admin.deleted, st.purged, st.counted)
			}
			if len(res.Results) != len(c.want) || !res.Healthy || res.PurgedScans != 0 {
				t.Fatalf("%s dry=%t: results %+v", c.name, dry, res.Results)
			}
			for _, r := range res.Results {
				if r.Status != "ok" || !strings.Contains(r.Detail, "still held through teams.yaml, webhook and scan data kept") {
					t.Errorf("%s dry=%t: row %+v", c.name, dry, r)
				}
			}
			switch {
			case dry && (len(st.rows) != len(c.st.rows) || len(res.Unclaimed) != 0):
				t.Errorf("%s: a dry run dropped %v", c.name, res.Unclaimed)
			case !dry && strings.Join(res.Unclaimed, ",") != strings.Join(c.want, ","):
				t.Errorf("%s: unclaimed %v, want %v", c.name, res.Unclaimed, c.want)
			}
		}
	}
}

// What the team's own teams.yaml covers is onboarded but stores no claim;
// the row says it is held through teams.yaml. What it does not cover is
// claimed as before.
func TestClaimAndOnboardStoresNoClaimForWhatTeamsYAMLHolds(t *testing.T) {
	cases := []struct {
		name    string
		tm      *config.Team
		scope   config.ProjectScope
		claimed string
		held    []string
	}{
		{"repo of a yaml project", newTeam(whole("PROJ")), repos("PROJ", "a"), "", []string{"PROJ/a"}},
		{"yaml project", newTeam(whole("proj")), whole("PROJ"), "", []string{"PROJ"}},
		{"yaml repo next to a new one", newTeam(repos("PROJ", "A")), repos("PROJ", "a", "b"), "PROJ/b", []string{"PROJ/a"}},
		{"whole project over yaml repos", newTeam(repos("PROJ", "a")), whole("PROJ"), "PROJ", nil},
	}
	for _, c := range cases {
		st := &fakeStore{}
		admin := claimAdmin()
		res, err := ClaimAndOnboard(context.Background(),
			request(admin, botReading("PROJ", "PROJ/a", "PROJ/b"), st, c.tm, Options{}), []config.ProjectScope{c.scope})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		// A repo of a project teams.yaml lists whole gets no repo hook: the
		// project hook covers it.
		if c.name == "repo of a yaml project" && (len(admin.created) != 0 || res.Results[0].Status != "skipped") {
			t.Errorf("%s: created %d hooks, row %+v", c.name, len(admin.created), res.Results[0])
		}
		if strings.Join(res.Claimed, ",") != c.claimed || len(st.rows) != len(res.Claimed) {
			t.Errorf("%s: claimed %v, rows %v; want %q", c.name, res.Claimed, st.rows, c.claimed)
		}
		var held []string
		for _, r := range res.Results {
			if strings.HasSuffix(r.Detail, "; held through teams.yaml, no claim stored") {
				held = append(held, r.Target.Key())
			}
		}
		if strings.Join(held, ",") != strings.Join(c.held, ",") {
			t.Errorf("%s: rows marked held %v, want %v (%+v)", c.name, held, c.held, res.Results)
		}
	}
}

// An UpstreamError from the admin proof aborts the removal before anything is
// deleted or purged.
func TestRemoveAndUnclaimUpstreamErrorAborts(t *testing.T) {
	admin := removeAdmin()
	admin.hookErr["PROJ/b"] = transportErr("dial tcp: timeout")
	st := repoClaims()
	_, err := RemoveAndUnclaim(context.Background(), request(admin, botReading(), st, newTeam(), Options{}),
		[]config.ProjectScope{whole("PROJ")})
	var ue *UpstreamError
	if !errors.As(err, &ue) || ue.Error() != "the forge is unreachable on PROJ/b: dial tcp: timeout" {
		t.Fatalf("err = %v, want *UpstreamError", err)
	}
	if len(admin.deleted) != 0 || len(st.purged) != 0 || len(st.removed) != 0 {
		t.Error("the removal wrote something before aborting")
	}
}

// A repo scope gives up exactly that repo; a project-level claim purges the
// whole project (repo "").
func TestRemoveAndUnclaimScopes(t *testing.T) {
	st := repoClaims()
	res, err := RemoveAndUnclaim(context.Background(), request(removeAdmin(), botReading(), st, newTeam(), Options{}),
		[]config.ProjectScope{repos("PROJ", "b")})
	if err != nil || strings.Join(res.Unclaimed, ",") != "PROJ/b" || strings.Join(st.purged, ",") != "PROJ/b" {
		t.Fatalf("repo scope: %+v, %v, purged %v", res, err, st.purged)
	}

	st = (&fakeStore{purgeN: map[string]int{"PROJ": 2}}).claimed(team, "PROJ", "")
	res, err = RemoveAndUnclaim(context.Background(), request(removeAdmin(), botReading(), st, newTeam(), Options{}),
		[]config.ProjectScope{whole("PROJ")})
	if err != nil {
		t.Fatalf("RemoveAndUnclaim: %v", err)
	}
	if strings.Join(st.purged, ",") != "PROJ" {
		t.Errorf("purged = %v, want the whole project", st.purged)
	}
	if len(st.removed) != 1 || st.removed[0].Repos != nil {
		t.Errorf("removed = %v, want a whole-project scope", st.removed)
	}
	if res.Text != RenderResults(res.Results) || !strings.Contains(res.Text, "purged 2 scan(s)") {
		t.Errorf("text =\n%s", res.Text)
	}
}

// The claims are dropped and the data purged in one store call, so the
// runner never sees a purged target still claimed; a failing call leaves
// the claims standing.
func TestRemoveAndUnclaimDropsAndPurgesTogether(t *testing.T) {
	st := repoClaims()
	if _, err := RemoveAndUnclaim(context.Background(), request(removeAdmin(), botReading(), st, newTeam(), Options{}),
		[]config.ProjectScope{whole("PROJ")}); err != nil {
		t.Fatal(err)
	}
	if st.unclaims != 1 || len(st.rows) != 0 || strings.Join(st.purged, ",") != "PROJ/a,PROJ/b" {
		t.Errorf("unclaims = %d, rows = %v, purged = %v", st.unclaims, st.rows, st.purged)
	}

	st = repoClaims()
	st.failPurge = errors.New("disk I/O error")
	if _, err := RemoveAndUnclaim(context.Background(), request(removeAdmin(), botReading(), st, newTeam(), Options{}),
		[]config.ProjectScope{whole("PROJ")}); err == nil {
		t.Fatal("a failed purge was swallowed")
	}
	if len(st.rows) != 2 {
		t.Errorf("a failed purge dropped claims: %v", st.rows)
	}
}

// Store failures abort with the cause.
func TestRemoveAndUnclaimStoreFailures(t *testing.T) {
	boom := errors.New("disk I/O error")
	for name, mk := range map[string]func() (*fakeStore, Options){
		"list":   func() (*fakeStore, Options) { return &fakeStore{listErr: boom}, Options{} },
		"purge":  func() (*fakeStore, Options) { s := repoClaims(); s.failPurge = boom; return s, Options{} },
		"count":  func() (*fakeStore, Options) { s := repoClaims(); s.failCount = boom; return s, Options{DryRun: true} },
		"remove": func() (*fakeStore, Options) { s := repoClaims(); s.failRemove = boom; return s, Options{} },
	} {
		st, opts := mk()
		_, err := RemoveAndUnclaim(context.Background(), request(removeAdmin(), botReading(), st, newTeam(), opts),
			[]config.ProjectScope{whole("PROJ")})
		if !errors.Is(err, boom) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// A stored claim that another team's teams.yaml block holds on the claim's
// server is reported; the team's own block, a third team's server, a
// disjoint repo or a claim left on the team's old server is not.
func TestYAMLOverlaps(t *testing.T) {
	own := newTeam(whole("OWN"))
	other := newTeam(whole("PAY"), repos("CORE", "a"))
	other.Slug = "other"
	moved := newTeam(whole("FAR"))
	moved.Slug, moved.Forge.BaseURL = "moved", "https://elsewhere.test"
	claims := []StoredClaim{
		{Team: team, Server: server, Project: "OWN"},
		{Team: team, Server: server, Project: "pay", Repo: "r1"},
		{Team: team, Server: server, Project: "CORE", Repo: "b"},
		{Team: team, Server: server, Project: "CORE"},
		{Team: team, Server: server, Project: "FAR"},
		{Team: team, Server: "https://old.test", Project: "PAY"},
	}
	got := YAMLOverlaps(claims, []*config.Team{own, other, moved})
	want := []ClaimOverlap{{Claim: claims[1], OtherTeam: "other"}, {Claim: claims[3], OtherTeam: "other"}}
	if !slices.Equal(got, want) {
		t.Fatalf("overlaps = %+v, want %+v", got, want)
	}
	if s := got[0].String(); s != "team platform claims pay/r1 on https://bitbucket.test, held by team other in teams.yaml" {
		t.Errorf("String() = %q", s)
	}
	// The team's url changed since it claimed: the claim is inert on the new
	// server, so it overlaps nothing there.
	stale := []StoredClaim{{Team: team, Server: "https://old.test", Project: "PAY"}}
	if got := YAMLOverlaps(stale, []*config.Team{own, other}); len(got) != 0 {
		t.Errorf("stale-server claim = %+v", got)
	}
}

// InertClaims counts, per team, the claims made on another server than its
// current url, by server; a disabled team's claims (not in teams) and a
// team's claims on its own server are not counted.
func TestInertClaims(t *testing.T) {
	moved := newTeam()
	claims := []StoredClaim{
		{Team: team, Server: server, Project: "A"},
		{Team: team, Server: "https://old.test", Project: "B"},
		{Team: team, Server: "https://old.test", Project: "C", Repo: "r"},
		{Team: team, Server: "https://older.test", Project: "D"},
		{Team: "gone", Server: "https://old.test", Project: "E"},
	}
	got := InertClaims(claims, []*config.Team{moved})
	want := map[string]map[string]int{team: {"https://old.test": 2, "https://older.test": 1}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("inert = %v, want %v", got, want)
	}
}

// Claims made on another server are not the team's on its current one:
// Effective, the claim flow's view and the remove flow all leave them out.
func TestClaimsCountOnlyOnTheTeamsServer(t *testing.T) {
	st := (&fakeStore{}).claimed(team, "PROJ", "a")
	st.rows = append(st.rows, claimRow{team, "https://old.test", "CORE", "", "seed"})
	eff, err := Effective(context.Background(), st, newTeam())
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := TargetsFor(eff, nil); !slices.Equal(got, []Target{{Project: "PROJ", Repo: "a"}}) {
		t.Errorf("targets = %v, want only the claim on the current server", got)
	}
	_, err = RemoveAndUnclaim(context.Background(), request(removeAdmin(), botReading(), st, newTeam(), Options{}),
		[]config.ProjectScope{whole("CORE")})
	var nc *NoClaim
	if !errors.As(err, &nc) || nc.Error() != "no claim on CORE" {
		t.Errorf("remove of an inert claim = %v, want no claim", err)
	}
}
