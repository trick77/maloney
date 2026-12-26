package onboarding

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/forge"
	"github.com/trick77/ship/kit/waittest"
)

func newOnboarder(t *testing.T, tm *config.Team, admin *fakeAdmin, bot *fakeBot, opts Options) *Onboarder {
	t.Helper()
	return New(admin, bot, tm, webhookURL, opts, nil)
}

func TestWebhookURL(t *testing.T) {
	for _, base := range []string{"https://maloney.test", "https://maloney.test/"} {
		if got := WebhookURL(base, "platform"); got != "https://maloney.test/webhooks/platform" {
			t.Errorf("WebhookURL(%q) = %q", base, got)
		}
	}
}

func TestInstanceURLCutsAtTheLastSeparator(t *testing.T) {
	cases := []struct{ url, want string }{
		{"https://maloney.test/webhooks/platform", "https://maloney.test"},
		// The cut is at the LAST separator, not the first.
		{"https://a/webhooks/x/webhooks/y", "https://a/webhooks/x"},
		{"https://a/other", "https://a/other"},
	}
	for _, c := range cases {
		if got := instanceURL(c.url); got != c.want {
			t.Errorf("instanceURL(%q) = %q, want %q", c.url, got, c.want)
		}
	}
}

// The trailing slash in the prefix is what stops a lookalike host matching.
func TestIsOursNeedsTheTrailingSlash(t *testing.T) {
	o := newOnboarder(t, newTeam(whole("PROJ")), &fakeAdmin{}, botReading(), Options{})
	cases := []struct {
		url  any
		want bool
	}{
		{webhookURL, true},
		{publicURL + WebhookPath + "other", true},
		// The evil lookalike: same prefix, different host.
		{"https://maloney.test.evil/webhooks/platform", false},
		// The bare instance URL with no path is not ours either.
		{publicURL, false},
		{nil, false},
	}
	for _, c := range cases {
		hook := asHook(map[string]any{"name": DefaultWebhookName, "url": c.url})
		if got := o.isOurs(&hook); got != c.want {
			t.Errorf("isOurs(url=%v) = %t, want %t", c.url, got, c.want)
		}
	}
}

// A hook left on a route of this instance that is no longer the team's is
// still ours: it is stale, not foreign, and updated in place.
func TestUpsertWebhookMovesAnOldRoute(t *testing.T) {
	old := publicURL + "/webhooks/old/" + team
	admin := &fakeAdmin{hooks: map[string][]map[string]any{"PROJ": {goodHook(map[string]any{"url": old})}}}
	id, diff, err := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading(), Options{}).
		UpsertWebhook(context.Background(), Target{Project: "PROJ"})
	want := "url: '" + old + "' -> '" + webhookURL + "'"
	if err != nil || id != 7 || strings.Join(diff, "|") != want || !slices.Equal(admin.updated, []int{7}) {
		t.Errorf("id = %d diff = %v err = %v updated = %v, want %s", id, diff, err, admin.updated, want)
	}
}

func TestQuoted(t *testing.T) {
	for in, want := range map[string]string{
		"plain":   "'plain'",
		"it's":    `"it's"`,
		`it's "x`: `'it\'s "x'`,
	} {
		if got := quoted(in); got != want {
			t.Errorf("quoted(%q) = %q, want %q", in, got, want)
		}
	}
}

// The hook asked for carries the team's own URL and secret.
func TestHookSpec(t *testing.T) {
	o := newOnboarder(t, newTeam(whole("PROJ")), &fakeAdmin{}, botReading(), Options{})
	if got, want := o.hookSpec(), (forge.HookSpec{Name: DefaultWebhookName, URL: webhookURL, Secret: secret}); got != want {
		t.Errorf("spec = %+v, want %+v", got, want)
	}
}

// Every failure of the bot read proof means "cannot write", never an error.
func TestClaimSwallowsEveryBotFailure(t *testing.T) {
	for _, err := range []error{statusErr(403, "no"), statusErr(500, "boom"), transportErr("dial tcp: timeout")} {
		o := newOnboarder(t, newTeam(whole("PROJ")), &fakeAdmin{}, &fakeBot{err: err}, Options{})
		claim := o.claim(context.Background(), Target{Project: "PROJ"})
		if !claim.Owned || claim.BotCanWrite {
			t.Errorf("%v: claim = %+v, want owned without bot write", err, claim)
		}
	}
}

func TestClaimOwnershipAndKind(t *testing.T) {
	cases := []struct {
		name   string
		team   *config.Team
		target Target
		owned  bool
		kind   string
	}{
		{"whole project", newTeam(whole("PROJ")), Target{Project: "PROJ"}, true, "whole"},
		{"repo under a whole claim", newTeam(whole("PROJ")), Target{Project: "PROJ", Repo: "r"}, true, "whole"},
		// A project target is not owned when only some repos are claimed.
		{"project under a repos claim", newTeam(repos("PROJ", "r")), Target{Project: "PROJ"}, false, "repos"},
		{"claimed repo", newTeam(repos("PROJ", "r")), Target{Project: "PROJ", Repo: "r"}, true, "repos"},
		{"unclaimed repo", newTeam(repos("PROJ", "r")), Target{Project: "PROJ", Repo: "q"}, false, "repos"},
		{"other project", newTeam(whole("PROJ")), Target{Project: "OTHER"}, false, "none"},
	}
	for _, c := range cases {
		o := newOnboarder(t, c.team, &fakeAdmin{}, botReading("PROJ", "PROJ/r", "OTHER"), Options{})
		claim := o.claim(context.Background(), c.target)
		if claim.Owned != c.owned || claim.Kind != c.kind {
			t.Errorf("%s: claim = %+v, want owned=%t kind=%q", c.name, claim, c.owned, c.kind)
		}
		// The bot is only ever asked about a target the team owns.
		if !c.owned && claim.BotCanWrite {
			t.Errorf("%s: bot checked on an unowned target", c.name)
		}
	}
}

func TestUpsertWebhookCreatesUpdatesAndRefusesForeign(t *testing.T) {
	ctx := context.Background()
	tm := newTeam(repos("PROJ", "my-repo"))
	target := Target{Project: "PROJ", Repo: "my-repo"}

	// missing -> create
	admin := &fakeAdmin{hooks: map[string][]map[string]any{"PROJ/my-repo": {}}}
	id, diff, err := newOnboarder(t, tm, admin, botReading(), Options{}).UpsertWebhook(ctx, target)
	if err != nil || id != 42 || strings.Join(diff, ",") != "create" {
		t.Fatalf("create: id=%d diff=%v err=%v", id, diff, err)
	}
	if len(admin.created) != 1 || admin.created[0].Secret != secret {
		t.Errorf("created = %+v", admin.created)
	}

	// up to date -> no write
	admin = &fakeAdmin{hooks: map[string][]map[string]any{"PROJ/my-repo": {goodHook(nil)}}}
	id, diff, err = newOnboarder(t, tm, admin, botReading(), Options{}).UpsertWebhook(ctx, target)
	if err != nil || id != 7 || len(diff) != 0 {
		t.Fatalf("up to date: id=%d diff=%v err=%v", id, diff, err)
	}
	if len(admin.updated) != 0 || len(admin.created) != 0 {
		t.Errorf("an up-to-date hook was written: updated=%v created=%v", admin.updated, admin.created)
	}

	// stale -> update in place
	admin = &fakeAdmin{hooks: map[string][]map[string]any{
		"PROJ/my-repo": {goodHook(map[string]any{"active": false})}}}
	id, diff, err = newOnboarder(t, tm, admin, botReading(), Options{}).UpsertWebhook(ctx, target)
	if err != nil || id != 7 || strings.Join(diff, ",") != "active: False -> True" {
		t.Fatalf("update: id=%d diff=%v err=%v", id, diff, err)
	}
	if len(admin.updated) != 1 || admin.updated[0] != 7 {
		t.Errorf("updated = %v, want [7]", admin.updated)
	}

	// foreign -> never rewritten
	admin = &fakeAdmin{hooks: map[string][]map[string]any{
		"PROJ/my-repo": {goodHook(map[string]any{"url": "https://old.test/webhooks/p"})}}}
	_, _, err = newOnboarder(t, tm, admin, botReading(), Options{}).UpsertWebhook(ctx, target)
	var fh *ForeignHook
	if !errors.As(err, &fh) {
		t.Fatalf("err = %v, want *ForeignHook", err)
	}
	want := "'maloney' hook points at another maloney instance (https://old.test/webhooks/p); " +
		"gone? remove it with that instance first, else use another name"
	if fh.Error() != want {
		t.Errorf("message =\n%q\nwant\n%q", fh.Error(), want)
	}
	if len(admin.updated) != 0 || len(admin.created) != 0 {
		t.Error("a foreign hook was written")
	}
}

// Listing, creating, updating and a hook without an id all surface as errors.
func TestUpsertWebhookErrors(t *testing.T) {
	ctx := context.Background()
	tm := newTeam(whole("PROJ"))
	target := Target{Project: "PROJ"}

	admin := &fakeAdmin{hookErr: map[string]error{"PROJ": statusErr(500, "x")}}
	if _, _, err := newOnboarder(t, tm, admin, botReading(), Options{}).UpsertWebhook(ctx, target); err == nil {
		t.Error("list failure swallowed")
	}
	admin = &fakeAdmin{
		hooks:    map[string][]map[string]any{"PROJ": {}},
		createFn: func() (int, error) { return 0, statusErr(400, "bad") },
	}
	if _, _, err := newOnboarder(t, tm, admin, botReading(), Options{}).UpsertWebhook(ctx, target); err == nil {
		t.Error("create failure swallowed")
	}
	admin = &fakeAdmin{
		hooks:    map[string][]map[string]any{"PROJ": {goodHook(map[string]any{"active": false})}},
		updateFn: func() error { return statusErr(409, "x") },
	}
	if _, _, err := newOnboarder(t, tm, admin, botReading(), Options{}).UpsertWebhook(ctx, target); err == nil {
		t.Error("update failure swallowed")
	}
	admin = &fakeAdmin{hooks: map[string][]map[string]any{"PROJ": {goodHook(map[string]any{"id": "x"})}}}
	if _, _, err := newOnboarder(t, tm, admin, botReading(), Options{}).UpsertWebhook(ctx, target); err == nil ||
		!strings.Contains(err.Error(), "no numeric id") {
		t.Errorf("err = %v, want the missing id", err)
	}
}

func TestHookID(t *testing.T) {
	if id, err := hookID(&forge.Hook{ID: 5}); err != nil || id != 5 {
		t.Errorf("hookID = %d, %v", id, err)
	}
	if _, err := hookID(&forge.Hook{}); err == nil {
		t.Error("a hook without an id has one")
	}
}

// A dry run reports the create with id -1 and touches nothing.
func TestUpsertWebhookDryRunWritesNothing(t *testing.T) {
	admin := &fakeAdmin{hooks: map[string][]map[string]any{"PROJ": {}}}
	o := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading("PROJ"), Options{DryRun: true})
	id, diff, err := o.UpsertWebhook(context.Background(), Target{Project: "PROJ"})
	if err != nil || id != -1 || strings.Join(diff, ",") != "create" {
		t.Fatalf("id=%d diff=%v err=%v", id, diff, err)
	}
	admin.hooks["PROJ"] = []map[string]any{goodHook(map[string]any{"active": false})}
	if id, diff, err = o.UpsertWebhook(context.Background(), Target{Project: "PROJ"}); err != nil || id != 7 || len(diff) != 1 {
		t.Fatalf("stale: id=%d diff=%v err=%v", id, diff, err)
	}
	if len(admin.created) != 0 || len(admin.updated) != 0 {
		t.Error("dry run wrote to Bitbucket")
	}
}

func strayAdmin() *fakeAdmin {
	return &fakeAdmin{
		repos: map[string][]string{"PROJ": {"my-repo", "", "other", "clean"}},
		hooks: map[string][]map[string]any{
			"PROJ/my-repo": {goodHook(map[string]any{"id": float64(8)})},
			"PROJ/other":   {goodHook(map[string]any{"id": float64(9), "url": "https://old.test/webhooks/p"})},
			"PROJ/clean":   {{"name": "something-else", "url": webhookURL + "/x"}},
		},
	}
}

func TestStrayRepoHooksSplitsOursFromForeignInListingOrder(t *testing.T) {
	stray, foreign, err := newOnboarder(t, newTeam(whole("PROJ")), strayAdmin(), botReading(), Options{}).
		StrayRepoHooks(context.Background(), "PROJ")
	if err != nil {
		t.Fatalf("StrayRepoHooks: %v", err)
	}
	if len(stray) != 1 || stray[0].Target.Key() != "PROJ/my-repo" || stray[0].ID != 8 {
		t.Errorf("stray = %+v", stray)
	}
	if len(foreign) != 1 || foreign[0] != "PROJ/other -> https://old.test/webhooks/p" {
		t.Errorf("foreign = %v", foreign)
	}
}

// Results are indexed back into listing order, and the listings overlap,
// bounded by repoHookConcurrency.
func TestStrayRepoHooksKeepsListingOrderUnderConcurrency(t *testing.T) {
	admin := strayAdmin()
	slugs := []string{"a", "b", "c", "d", "e", "f", "g", "h"}
	admin.repos["BIG"] = slugs
	admin.hooks = map[string][]map[string]any{}
	for i, s := range slugs {
		admin.hooks["BIG/"+s] = []map[string]any{goodHook(map[string]any{"id": float64(100 + i)})}
	}
	// The first two listings wait for each other, so the overlap does not
	// depend on scheduling; sequential listings would hang here and fail.
	// The wait runs on the listing's goroutine, where t.Fatal must not: a
	// hang is recorded and reported below.
	var entered atomic.Int64
	var hung atomic.Bool
	gate := make(chan struct{})
	admin.onList = func(_, _ string) {
		if entered.Add(1) == 2 {
			close(gate)
		}
		select {
		case <-gate:
		case <-time.After(waittest.HangGuard):
			hung.Store(true)
		}
	}
	stray, _, err := newOnboarder(t, newTeam(whole("BIG")), admin, botReading(), Options{}).
		StrayRepoHooks(context.Background(), "BIG")
	if err != nil {
		t.Fatalf("StrayRepoHooks: %v", err)
	}
	if hung.Load() {
		t.Fatal("no second listing joined the first: the listings ran one at a time")
	}
	if len(stray) != len(slugs) {
		t.Fatalf("got %d stray hooks, want %d", len(stray), len(slugs))
	}
	for i, s := range slugs {
		if stray[i].Target.Repo != s || stray[i].ID != 100+i {
			t.Errorf("stray[%d] = %+v, want %s#%d", i, stray[i], s, 100+i)
		}
	}
	if m := admin.maxInFlight.Load(); m > repoHookConcurrency || m < 2 {
		t.Errorf("max listings in flight = %d, want 2..%d", m, repoHookConcurrency)
	}
}

// The first error in listing order wins and propagates.
func TestStrayRepoHooksPropagatesTheFirstError(t *testing.T) {
	admin := strayAdmin()
	admin.hookErr = map[string]error{
		"PROJ/other": statusErr(500, "boom"),
		"PROJ/clean": statusErr(503, "later"),
	}
	if _, _, err := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading(), Options{}).
		StrayRepoHooks(context.Background(), "PROJ"); err == nil || !strings.Contains(err.Error(), "500") {
		t.Errorf("err = %v, want the 500", err)
	}
	// A failed repo listing propagates too.
	admin = strayAdmin()
	admin.reposErr = map[string]error{"PROJ": statusErr(403, "no")}
	if _, _, err := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading(), Options{}).
		StrayRepoHooks(context.Background(), "PROJ"); err == nil {
		t.Error("a failed repo listing was swallowed")
	}
	// A forge that cannot list a project has no project targets: no stray
	// hooks, not a failure.
	admin = strayAdmin()
	admin.reposErr = map[string]error{"PROJ": fmt.Errorf("list: %w", forge.ErrUnsupported)}
	if stray, foreign, err := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading(), Options{}).
		StrayRepoHooks(context.Background(), "PROJ"); err != nil || len(stray)+len(foreign) != 0 {
		t.Errorf("no project listing = %v, %v, %v", stray, foreign, err)
	}
	// One of our hooks without an id is a failure again.
	admin = strayAdmin()
	admin.hooks["PROJ/my-repo"] = []map[string]any{goodHook(map[string]any{"id": nil})}
	if _, _, err := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading(), Options{}).
		StrayRepoHooks(context.Background(), "PROJ"); err == nil {
		t.Error("a hook without an id was swallowed")
	}
}

// Pruning deletes ours and never touches the foreign one; a dry run reports
// the same without deleting.
func TestPruneRepoHooksLeavesForeign(t *testing.T) {
	admin := strayAdmin()
	pruned, err := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading(), Options{DryRun: true}).
		PruneRepoHooks(context.Background(), "PROJ")
	if err != nil || strings.Join(pruned, ",") != "PROJ/my-repo" || len(admin.deleted) != 0 {
		t.Fatalf("dry run: pruned = %v, deleted = %v, err = %v", pruned, admin.deleted, err)
	}
	pruned, err = newOnboarder(t, newTeam(whole("PROJ")), admin, botReading(), Options{}).
		PruneRepoHooks(context.Background(), "PROJ")
	if err != nil || strings.Join(pruned, ",") != "PROJ/my-repo" {
		t.Fatalf("pruned = %v, err = %v", pruned, err)
	}
	if strings.Join(admin.deleted, ",") != "PROJ/my-repo#8" {
		t.Errorf("deleted = %v, want only our stray hook", admin.deleted)
	}

	admin = strayAdmin()
	admin.deleteFn = func(string, string, int) error { return statusErr(500, "x") }
	if _, err := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading(), Options{}).
		PruneRepoHooks(context.Background(), "PROJ"); err == nil {
		t.Error("a failed delete was swallowed")
	}
}

func TestRefuseRepoTarget(t *testing.T) {
	ctx := context.Background()
	repoTarget := Target{Project: "PROJ", Repo: "my-repo"}

	// A project target is never refused.
	if got, err := newOnboarder(t, newTeam(whole("PROJ")), &fakeAdmin{}, botReading(), Options{}).
		refuseRepoTarget(ctx, Target{Project: "PROJ"}, Claim{Kind: "whole"}); got != "" || err != nil {
		t.Errorf("project target refused: %q %v", got, err)
	}

	// A repo under a whole-project claim is refused without asking Bitbucket.
	got, err := newOnboarder(t, newTeam(whole("PROJ")), &fakeAdmin{}, botReading(), Options{}).
		refuseRepoTarget(ctx, repoTarget, Claim{Kind: "whole"})
	if err != nil || got != wholeClaimReason(repoTarget) {
		t.Errorf("whole claim: %q %v", got, err)
	}

	// Our project hook next to the repo target: refused, naming its id.
	admin := &fakeAdmin{hooks: map[string][]map[string]any{"PROJ": {goodHook(map[string]any{"id": float64(5)})}}}
	got, err = newOnboarder(t, newTeam(repos("PROJ", "my-repo")), admin, botReading(), Options{}).
		refuseRepoTarget(ctx, repoTarget, Claim{Kind: "repos"})
	want := "PROJ still has this instance's project webhook (id=5), which delivers every event as well; remove it first"
	if err != nil || got != want {
		t.Errorf("project hook present:\n%q\nwant\n%q (err %v)", got, want, err)
	}

	// Without a readable id it still refuses.
	admin = &fakeAdmin{hooks: map[string][]map[string]any{"PROJ": {goodHook(map[string]any{"id": nil})}}}
	if got, _ := newOnboarder(t, newTeam(repos("PROJ", "my-repo")), admin, botReading(), Options{}).
		refuseRepoTarget(ctx, repoTarget, Claim{Kind: "repos"}); !strings.Contains(got, "(id=None)") {
		t.Errorf("no id: %q", got)
	}

	// A foreign project hook is not ours and does not block.
	admin = &fakeAdmin{hooks: map[string][]map[string]any{
		"PROJ": {goodHook(map[string]any{"url": "https://old.test/webhooks/p"})}}}
	if got, err := newOnboarder(t, newTeam(repos("PROJ", "my-repo")), admin, botReading(), Options{}).
		refuseRepoTarget(ctx, repoTarget, Claim{Kind: "repos"}); got != "" || err != nil {
		t.Errorf("foreign project hook blocked: %q %v", got, err)
	}

	// 401/403 on the guard: no project admin, nothing more to check.
	admin = &fakeAdmin{hookErr: map[string]error{"PROJ": statusErr(403, "nope")}}
	if got, err := newOnboarder(t, newTeam(repos("PROJ", "my-repo")), admin, botReading(), Options{}).
		refuseRepoTarget(ctx, repoTarget, Claim{Kind: "repos"}); got != "" || err != nil {
		t.Errorf("HTTP 403: %q %v", got, err)
	}

	// Any other failure is an error: a hiccup is not a licence to double-hook.
	admin = &fakeAdmin{hookErr: map[string]error{"PROJ": statusErr(503, "x")}}
	if _, err := newOnboarder(t, newTeam(repos("PROJ", "my-repo")), admin, botReading(), Options{}).
		refuseRepoTarget(ctx, repoTarget, Claim{Kind: "repos"}); err == nil {
		t.Error("a 503 was swallowed")
	}
}

// The onboarder logs through the logger it is handed, which carries team=,
// and never the webhook secret.
func TestOnboarderLogsCarryTheTeam(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil)).With("team", team)
	admin := &fakeAdmin{hooks: map[string][]map[string]any{"PROJ": {}}, repos: map[string][]string{}}
	o := New(admin, botReading(), newTeam(whole("PROJ")), webhookURL, Options{GrantBot: true}, log)
	if res, err := o.Onboard(context.Background(), Target{Project: "PROJ"}); err != nil || res.Status != "ok" {
		t.Fatalf("Onboard: %+v, %v", res, err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) < 2 {
		t.Fatalf("log = %q, want the grant and the create", buf.String())
	}
	for _, l := range lines {
		if !strings.Contains(l, `"team":"platform"`) {
			t.Errorf("line without team=: %s", l)
		}
		if strings.Contains(l, secret) {
			t.Errorf("line carries the webhook secret: %s", l)
		}
	}
}
