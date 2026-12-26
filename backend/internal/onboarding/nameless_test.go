package onboarding

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/forge"
)

// namelessAdmin is a forge whose hooks have no name and which has no project
// targets, as GitHub: everything project-wide is forge.ErrUnsupported.
type namelessAdmin struct {
	hooks map[string][]forge.Hook
	// write are the targets the bot can write to; a grant alone is only an
	// invitation and does not add to it.
	write    map[string]bool
	grantErr error
	// accessErr fails every Access.
	accessErr error
	calls     int
	writes    []string
}

func (f *namelessAdmin) Hooks(_ context.Context, project, repo string) ([]forge.Hook, error) {
	f.calls++
	if repo == "" {
		return nil, forge.ErrUnsupported
	}
	hooks, ok := f.hooks[hookKey(project, repo)]
	if !ok {
		return nil, statusErr(404, "Not Found")
	}
	return hooks, nil
}

func (f *namelessAdmin) HookDrift(h forge.Hook, spec forge.HookSpec) []string {
	if h.URL == spec.URL {
		return nil
	}
	return []string{"url"}
}

func (f *namelessAdmin) CreateHook(_ context.Context, project, repo string, spec forge.HookSpec) (int, error) {
	f.writes = append(f.writes, "create "+hookKey(project, repo)+" "+spec.URL+" "+spec.Secret)
	return 42, nil
}

func (f *namelessAdmin) UpdateHook(_ context.Context, project, repo string, id int, spec forge.HookSpec) error {
	f.writes = append(f.writes, fmt.Sprintf("update %s#%d %s", hookKey(project, repo), id, spec.URL))
	return nil
}

func (f *namelessAdmin) DeleteHook(_ context.Context, project, repo string, id int) error {
	f.writes = append(f.writes, fmt.Sprintf("delete %s#%d", hookKey(project, repo), id))
	return nil
}

func (f *namelessAdmin) Access(_ context.Context, project, repo, _ string) (forge.Access, error) {
	if repo == "" {
		return forge.Access{}, forge.ErrUnsupported
	}
	if f.accessErr != nil {
		return forge.Access{}, f.accessErr
	}
	if f.write[hookKey(project, repo)] {
		return forge.Access{CanWrite: true, Label: "write"}, nil
	}
	return forge.Access{}, nil
}

func (f *namelessAdmin) GrantWrite(_ context.Context, project, repo, username string) (string, error) {
	if f.grantErr != nil {
		return "", f.grantErr
	}
	f.writes = append(f.writes, "grant "+hookKey(project, repo)+" "+username)
	return "write", nil
}

func (f *namelessAdmin) ListProjectRepos(context.Context, string) ([]forge.Repo, error) {
	f.calls++
	return nil, forge.ErrUnsupported
}

func githubTeam(scopes ...config.ProjectScope) *config.Team {
	tm := newTeam(scopes...)
	tm.Forge.Kind = config.KindGitHub
	return tm
}

var acmeAPI = Target{Project: "acme", Repo: "api"}

func namelessWith(hooks ...forge.Hook) *namelessAdmin {
	return &namelessAdmin{hooks: map[string][]forge.Hook{"acme/api": hooks}, write: map[string]bool{"acme/api": true}}
}

func TestNamelessStatus(t *testing.T) {
	ours := forge.Hook{ID: 7, URL: webhookURL}
	for _, c := range []struct {
		name  string
		hooks []forge.Hook
		want  string
	}{
		{"none", nil, "missing"},
		{"ours", []forge.Hook{ours}, "ok"},
		{"ours among others", []forge.Hook{{ID: 1, URL: "https://ci.test/hook"}, ours}, "ok"},
		{"the team's own URL before another of the instance",
			[]forge.Hook{{ID: 1, URL: publicURL + WebhookPath + "other"}, ours}, "ok"},
		{"an old route of the instance", []forge.Hook{{ID: 1, URL: publicURL + "/webhooks/old/" + team}}, "stale: url"},
		// None of these is ours, and none is reported as foreign.
		{"another instance", []forge.Hook{{ID: 1, URL: "https://intg.test/webhooks/" + team}}, "missing"},
		{"a lookalike host", []forge.Hook{{ID: 1, URL: publicURL + ".evil/webhooks/" + team}}, "missing"},
		{"another path on this host", []forge.Hook{{ID: 1, URL: publicURL + "/ci"}}, "missing"},
		{"no url", []forge.Hook{{ID: 1}}, "missing"},
	} {
		admin := namelessWith(c.hooks...)
		o := New(admin, botReading("acme/api"), githubTeam(repos("acme", "api")), webhookURL, Options{}, nil)
		row, err := o.Status(context.Background(), acmeAPI)
		if err != nil || !row.Owned || !row.BotCanWrite || row.Webhook != c.want || len(row.Foreign)+len(row.Stray) != 0 {
			t.Errorf("%s: row = %+v, %v, want webhook %q", c.name, row, err, c.want)
		}
		// The project is never asked: there is no project hook to collide with.
		if admin.calls != 1 {
			t.Errorf("%s: %d listings, want the repo's alone", c.name, admin.calls)
		}
	}
}

// A claim with grant-bot: the admin invites the bot, the bot accepts, the
// hook is created next to the ones of others.
func TestNamelessClaimGrantsAcceptsAndHooks(t *testing.T) {
	admin := namelessWith(forge.Hook{ID: 1, URL: "https://ci.test/hook"})
	admin.write = map[string]bool{}
	bot, st := botReading(), &fakeStore{}
	bot.onAccept = func(key string) { admin.write[key] = true }
	req := Request{Admin: admin, Bot: bot, Claims: st, Team: githubTeam(), WebhookURL: webhookURL,
		Caller: "team:" + team, Opts: Options{GrantBot: true}}
	res, err := ClaimAndOnboard(context.Background(), req, []config.ProjectScope{repos("acme", "api")})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Results) != 1 || res.Results[0].Status != "ok" ||
		res.Results[0].Detail != "webhook created (id=42), maloney-bot granted write" {
		t.Errorf("results = %+v", res.Results)
	}
	want := []string{"grant acme/api maloney-bot", "create acme/api " + webhookURL + " " + secret}
	if !slices.Equal(admin.writes, want) {
		t.Errorf("writes = %v, want %v", admin.writes, want)
	}
	if !slices.Equal(bot.accepted, []string{"acme/api"}) || !slices.Equal(res.Claimed, []string{"acme/api"}) {
		t.Errorf("accepted = %v, claimed = %v", bot.accepted, res.Claimed)
	}
}

func TestNamelessGrantFailures(t *testing.T) {
	ctx := context.Background()
	run := func(admin *namelessAdmin, bot *fakeBot, opts Options) (TargetResult, error) {
		admin.write = nil
		return New(admin, bot, githubTeam(repos("acme", "api")), webhookURL, opts, nil).Onboard(ctx, acmeAPI)
	}

	admin := namelessWith()
	res, err := run(admin, botReading(), Options{})
	if err != nil || res.Status != "skipped" ||
		res.Detail != "maloney-bot cannot write to it; grant maloney-bot write on the forge or run grant-bot" {
		t.Errorf("without grant-bot = %+v, %v", res, err)
	}
	res, err = run(admin, botReading(), Options{GrantBot: true, DryRun: true})
	if err != nil || res.Detail != "dry-run: webhook created (id=-1), maloney-bot granted write" || len(admin.writes) != 0 {
		t.Errorf("dry run = %+v, %v, writes %v", res, err, admin.writes)
	}

	admin.grantErr = statusErr(403, "no")
	bot := botReading()
	if res, err = run(admin, bot, Options{GrantBot: true}); err != nil || res.Status != "failed" ||
		res.Detail != "grant write to maloney-bot: HTTP 403: no" || len(bot.accepted) != 0 {
		t.Errorf("failed grant = %+v, %v, accepted %v", res, err, bot.accepted)
	}

	// An invitation not accepted leaves the bot without access: no hook.
	admin = namelessWith()
	bot = &fakeBot{acceptErr: statusErr(500, "boom")}
	if res, err = run(admin, bot, Options{GrantBot: true}); err != nil || res.Status != "failed" ||
		res.Detail != "accept write as maloney-bot: HTTP 500: boom" || len(admin.writes) != 1 {
		t.Errorf("failed accept = %+v, %v, writes %v", res, err, admin.writes)
	}
	bot.acceptErr = transportErr("dial tcp: timeout")
	if _, err = run(admin, bot, Options{GrantBot: true}); !errors.Is(err, bot.acceptErr) {
		t.Errorf("unreachable on accept = %v", err)
	}

	// Granted and accepted, but the account named is not the one that gained
	// access: no success, no hook.
	admin, bot = namelessWith(), botReading()
	if res, err = run(admin, bot, Options{GrantBot: true}); err != nil || res.Status != "failed" ||
		res.Detail != "maloney-bot was granted write but still cannot write: is `username` the account "+
			"the token belongs to, and is the invitation accepted?" ||
		len(bot.accepted) != 1 || !slices.Equal(admin.writes, []string{"grant acme/api maloney-bot"}) {
		t.Errorf("no access after the grant = %+v, %v, writes %v", res, err, admin.writes)
	}
	admin.accessErr = statusErr(500, "boom")
	if res, err = run(admin, bot, Options{GrantBot: true}); err != nil || res.Status != "failed" ||
		res.Detail != "read the access of maloney-bot after granting write: HTTP 500: boom" {
		t.Errorf("access unreadable after the grant = %+v, %v", res, err)
	}
	admin.accessErr = transportErr("dial tcp: timeout")
	if _, err = run(admin, bot, Options{GrantBot: true}); !errors.Is(err, admin.accessErr) {
		t.Errorf("unreachable after the grant = %v", err)
	}
}

// A whole-project grant has no invitation to accept.
func TestProjectGrantAcceptsNothing(t *testing.T) {
	admin, bot := claimAdmin(), botReading()
	res, err := newOnboarder(t, newTeam(whole("PROJ")), admin, bot, Options{GrantBot: true}).
		Onboard(context.Background(), Target{Project: "PROJ"})
	if err != nil || res.Status != "ok" || len(admin.grants) != 1 || len(bot.accepted) != 0 {
		t.Errorf("res = %+v, %v, grants %v, accepted %v", res, err, admin.grants, bot.accepted)
	}
}

func TestNamelessUpdateAndRemove(t *testing.T) {
	ctx := context.Background()
	ci := forge.Hook{ID: 1, URL: "https://ci.test/hook"}
	tm := githubTeam(repos("acme", "api"))

	admin := namelessWith(ci, forge.Hook{ID: 7, URL: publicURL + "/webhooks/old/" + team})
	res, err := New(admin, botReading("acme/api"), tm, webhookURL, Options{}, nil).Onboard(ctx, acmeAPI)
	if err != nil || res.Detail != "webhook updated (id=7)" ||
		!slices.Equal(admin.writes, []string{"update acme/api#7 " + webhookURL}) {
		t.Errorf("update = %+v, %v, writes %v", res, err, admin.writes)
	}

	// An up-to-date hook answers an empty diff, not null, whatever the client
	// returns.
	admin = namelessWith(forge.Hook{ID: 7, URL: webhookURL})
	res, err = New(admin, botReading("acme/api"), tm, webhookURL, Options{}, nil).Onboard(ctx, acmeAPI)
	if err != nil || res.Detail != "webhook already up to date" || res.Diff == nil || len(admin.writes) != 0 {
		t.Errorf("up to date = %+v, %v, writes %v", res, err, admin.writes)
	}

	admin = namelessWith(ci, forge.Hook{ID: 7, URL: webhookURL})
	st := (&fakeStore{purgeN: map[string]int{"acme/api": 2}}).claimed(team, "acme", "api")
	req := Request{Admin: admin, Bot: botReading(), Claims: st, Team: githubTeam(), WebhookURL: webhookURL}
	out, err := RemoveAndUnclaim(ctx, req, []config.ProjectScope{repos("acme", "api")})
	if err != nil {
		t.Fatal(err)
	}
	if out.Results[0].Detail != "webhook removed: id=7; purged 2 scan(s)" ||
		!slices.Equal(admin.writes, []string{"delete acme/api#7"}) || len(st.rows) != 0 {
		t.Errorf("remove = %+v, writes %v, rows %v", out.Results, admin.writes, st.rows)
	}

	admin = namelessWith(ci)
	res, err = New(admin, botReading(), tm, webhookURL, Options{}, nil).Remove(ctx, acmeAPI)
	if err != nil || res.Status != "skipped" || res.Detail != "no webhook of this instance found" || len(admin.writes) != 0 {
		t.Errorf("nothing to remove = %+v, %v, writes %v", res, err, admin.writes)
	}
}

// A whole project is no target on such a forge: every path refuses it before
// the forge or the store is touched.
func TestProjectTargetRefused(t *testing.T) {
	ctx := context.Background()
	for name, call := range map[string]func(Request) error{
		"claim": func(r Request) error {
			_, err := ClaimAndOnboard(ctx, r, []config.ProjectScope{repos("acme", "api"), whole("other")})
			return err
		},
		"remove": func(r Request) error {
			_, err := RemoveAndUnclaim(ctx, r, []config.ProjectScope{repos("acme", "api"), whole("other")})
			return err
		},
		"targets": func(r Request) error {
			_, err := TargetsFor(r.Team, []string{"acme/api", "other"})
			return err
		},
		"held": func(Request) error {
			_, err := TargetsFor(githubTeam(whole("other")), nil)
			return err
		},
	} {
		admin := namelessWith()
		st := (&fakeStore{}).claimed(team, "acme", "api")
		err := call(Request{Admin: admin, Bot: botReading(), Claims: st, WebhookURL: webhookURL,
			Team: githubTeam(repos("acme", "api"))})
		var pt *ProjectTarget
		if !errors.As(err, &pt) || pt.Project != "other" || !strings.Contains(pt.Error(), "OWNER/repo") {
			t.Errorf("%s: err = %v, want a *ProjectTarget on other", name, err)
		}
		if admin.calls != 0 || len(admin.writes) != 0 || len(st.rows) != 1 || st.unclaims != 0 {
			t.Errorf("%s: calls %d writes %v rows %v", name, admin.calls, admin.writes, st.rows)
		}
	}
}
