package onboarding

import (
	"context"
	"strings"
	"testing"

	"github.com/trick77/maloney/internal/bitbucket"
)

func TestStatusOkWithStrayAndForeign(t *testing.T) {
	admin := strayAdmin()
	admin.hooks["PROJ"] = []map[string]any{goodHook(nil)}
	row, err := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading("PROJ"), Options{}).
		Status(context.Background(), Target{Project: "PROJ"})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !row.Owned || !row.BotCanWrite || row.Webhook != "ok" {
		t.Errorf("row = %+v", row)
	}
	if strings.Join(row.Stray, ",") != "PROJ/my-repo" {
		t.Errorf("stray = %v", row.Stray)
	}
	if strings.Join(row.Foreign, ",") != "PROJ/other -> https://old.test/webhooks/bitbucket/p" {
		t.Errorf("foreign = %v", row.Foreign)
	}
	// Foreign alone does not spoil health; the stray hook does.
	if StatusHealthy([]StatusRow{row}) {
		t.Error("a row with a stray hook reported healthy")
	}
}

// The hook verdict stands when only the repo listing fails; the row is still
// not healthy, and says why.
func TestStatusRepoListingFailureAnnotatesTheVerdict(t *testing.T) {
	admin := strayAdmin()
	admin.hooks["PROJ"] = []map[string]any{goodHook(nil)}
	admin.reposErr = map[string]error{"PROJ": statusErr(500, "boom")}
	row, err := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading("PROJ"), Options{}).
		Status(context.Background(), Target{Project: "PROJ"})
	if err != nil || row.Webhook != "ok (repo hooks unchecked: HTTP 500)" || len(row.Stray) != 0 {
		t.Errorf("row = %+v, %v", row, err)
	}
	admin.reposErr = map[string]error{"PROJ": transportErr("dial tcp: timeout")}
	row, err = newOnboarder(t, newTeam(whole("PROJ")), admin, botReading("PROJ"), Options{}).
		Status(context.Background(), Target{Project: "PROJ"})
	if err != nil || row.Webhook != "ok (repo hooks unchecked: dial tcp: timeout)" {
		t.Errorf("row = %+v, %v", row, err)
	}
}

func TestStatusVerdicts(t *testing.T) {
	stale := goodHook(map[string]any{"events": []any{"pr:merged"}, "configuration": map[string]any{}})
	cases := []struct {
		name string
		hook []map[string]any
		err  error
		want string
		sub  bool
	}{
		{name: "missing", hook: []map[string]any{}, want: "missing"},
		{name: "foreign", hook: []map[string]any{goodHook(map[string]any{"url": "https://old.test/webhooks/bitbucket/x"})},
			want: "foreign: https://old.test/webhooks/bitbucket/x"},
		{name: "stale", hook: []map[string]any{stale},
			want: "stale: events: missing=", sub: true},
		{name: "http 401", err: statusErr(401, "not permitted"), want: "HTTP 401"},
		{name: "transport", err: transportErr("dial tcp: timeout"), want: "error: dial tcp: timeout"},
	}
	for _, c := range cases {
		admin := &fakeAdmin{
			hooks:   map[string][]map[string]any{"PROJ": {}},
			hookErr: map[string]error{},
		}
		if c.err != nil {
			admin.hookErr["PROJ/my-repo"] = c.err
		} else {
			admin.hooks["PROJ/my-repo"] = c.hook
		}
		row, err := newOnboarder(t, newTeam(repos("PROJ", "my-repo")), admin, botReading("PROJ/my-repo"), Options{}).
			Status(context.Background(), Target{Project: "PROJ", Repo: "my-repo"})
		if err != nil {
			t.Fatalf("%s: Status: %v", c.name, err)
		}
		ok := row.Webhook == c.want
		if c.sub {
			ok = strings.HasPrefix(row.Webhook, c.want) &&
				strings.Contains(row.Webhook, "configuration.secret: (unset) -> (set)")
		}
		if !ok {
			t.Errorf("%s: webhook = %q, want %q", c.name, row.Webhook, c.want)
		}
	}
}

func TestStatusNotOwnedAndWholeClaimBlock(t *testing.T) {
	admin := &fakeAdmin{hooks: map[string][]map[string]any{"PROJ": {}}}
	o := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading("PROJ", "PROJ/my-repo"), Options{})

	other, err := o.Status(context.Background(), Target{Project: "OTHER"})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if other.Owned || other.BotCanWrite || !strings.Contains(other.Webhook, "claim it first") {
		t.Errorf("unowned row = %+v", other)
	}

	// A repo target under a whole-project claim would double-deliver.
	blocked, err := o.Status(context.Background(), Target{Project: "PROJ", Repo: "my-repo"})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !blocked.Owned || !strings.HasPrefix(blocked.Webhook, "blocked: this team holds all of PROJ") {
		t.Errorf("blocked row = %+v", blocked)
	}
}

// A Bitbucket hiccup on the guard is an error, not a licence to double-hook.
func TestGuardFailureIsReportedNotIgnored(t *testing.T) {
	ctx := context.Background()
	tm := newTeam(repos("PROJ", "my-repo"))
	target := Target{Project: "PROJ", Repo: "my-repo"}

	// 403 on the guard: no project admin, the repo verdict stands.
	admin := &fakeAdmin{
		hooks:   map[string][]map[string]any{"PROJ/my-repo": {}},
		hookErr: map[string]error{"PROJ": statusErr(403, "no")},
	}
	row, err := newOnboarder(t, tm, admin, botReading("PROJ/my-repo"), Options{}).Status(ctx, target)
	if err != nil || row.Webhook != "missing" {
		t.Errorf("403 guard: webhook = %q, err = %v", row.Webhook, err)
	}

	// 503 on the guard: onboard fails the target, naming the status.
	admin = &fakeAdmin{
		hooks:   map[string][]map[string]any{"PROJ/my-repo": {}},
		hookErr: map[string]error{"PROJ": statusErr(503, "unavailable")},
	}
	o := newOnboarder(t, tm, admin, botReading("PROJ/my-repo"), Options{})
	res, err := o.Onboard(ctx, target)
	if err != nil {
		t.Fatalf("Onboard: %v", err)
	}
	if res.Status != "failed" || !strings.Contains(res.Detail, "HTTP 503") {
		t.Errorf("result = %+v", res)
	}

	// Status maps the same failure to a row of its own.
	row, err = o.Status(ctx, target)
	if err != nil || row.Webhook != "project hook check HTTP 503" {
		t.Errorf("503 status row: webhook = %q, err = %v", row.Webhook, err)
	}

	// A project hook of ours blocks the repo target in both.
	admin = &fakeAdmin{hooks: map[string][]map[string]any{"PROJ": {goodHook(nil)}, "PROJ/my-repo": {}}}
	o = newOnboarder(t, tm, admin, botReading("PROJ/my-repo"), Options{})
	if row, _ := o.Status(ctx, target); !strings.HasPrefix(row.Webhook, "blocked: PROJ still has") {
		t.Errorf("blocked status = %q", row.Webhook)
	}
	if res, _ := o.Onboard(ctx, target); res.Status != "skipped" || !strings.HasPrefix(res.Detail, "PROJ still has") {
		t.Errorf("blocked onboard = %+v", res)
	}
}

// A transport failure in the guard is not a verdict: it escapes to Run,
// which turns it into an error row, and the status row loses its claim.
func TestTransportFailureInTheGuardEscapesToRun(t *testing.T) {
	ctx := context.Background()
	tm := newTeam(repos("PROJ", "my-repo"))
	target := Target{Project: "PROJ", Repo: "my-repo"}
	admin := &fakeAdmin{
		hooks:   map[string][]map[string]any{"PROJ/my-repo": {}},
		hookErr: map[string]error{"PROJ": transportErr("dial tcp: no route to host")},
	}
	o := newOnboarder(t, tm, admin, botReading("PROJ/my-repo"), Options{})

	if _, err := o.Status(ctx, target); err == nil {
		t.Fatal("Status swallowed the transport failure")
	}
	rows, _, _, healthy := Run(ctx, o, ActionStatus, []Target{target})
	if len(rows) != 1 {
		t.Fatalf("rows = %v", rows)
	}
	if rows[0].Owned || rows[0].BotCanWrite {
		t.Errorf("the error row kept its claim: %+v", rows[0])
	}
	if rows[0].Webhook != "error: dial tcp: no route to host" {
		t.Errorf("webhook = %q", rows[0].Webhook)
	}
	if healthy {
		t.Error("an error row reported healthy")
	}

	if _, err := o.Onboard(ctx, target); err == nil {
		t.Fatal("Onboard swallowed the transport failure")
	}
	_, results, _, healthy := Run(ctx, o, ActionOnboard, []Target{target})
	if results[0].Status != "failed" ||
		results[0].Detail != "unexpected error: dial tcp: no route to host" {
		t.Errorf("result = %+v", results[0])
	}
	if healthy {
		t.Error("a failed row reported healthy")
	}
}

// A transport failure in the grant escapes to Run the same way.
func TestTransportFailureInTheGrantEscapesToRun(t *testing.T) {
	admin := &fakeAdmin{
		hooks:   map[string][]map[string]any{"PROJ": {}},
		hookErr: map[string]error{"grant:PROJ": transportErr("dial tcp: timeout")},
		repos:   map[string][]string{},
	}
	o := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading(), Options{GrantBot: true})
	if _, err := o.Onboard(context.Background(), Target{Project: "PROJ"}); err == nil {
		t.Fatal("Onboard swallowed the transport failure in the grant")
	}
	_, results, _, _ := Run(context.Background(), o, ActionGrantBot, []Target{{Project: "PROJ"}})
	if !strings.HasPrefix(results[0].Detail, "unexpected error: ") {
		t.Errorf("result = %+v", results[0])
	}

	// An HTTP failure in the grant stays inside Onboard, with the body.
	admin.hookErr["grant:PROJ"] = statusErr(403, "not permitted")
	res, err := o.Onboard(context.Background(), Target{Project: "PROJ"})
	if err != nil {
		t.Fatalf("Onboard: %v", err)
	}
	want := "grant PROJECT_WRITE to maloney-bot: HTTP 403: not permitted"
	if res.Status != "failed" || res.Detail != want {
		t.Errorf("detail = %q, want %q", res.Detail, want)
	}
}

func TestOnboardCreateWithGrantAndPrune(t *testing.T) {
	admin := strayAdmin()
	admin.hooks["PROJ"] = []map[string]any{}
	// The bot cannot read the project yet, so the grant runs first.
	res, err := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading(), Options{GrantBot: true}).
		Onboard(context.Background(), Target{Project: "PROJ"})
	if err != nil {
		t.Fatalf("Onboard: %v", err)
	}
	want := "webhook created (id=42), maloney-bot granted PROJECT_WRITE, pruned 1 repo hook(s): PROJ/my-repo"
	if res.Status != "ok" || res.Detail != want {
		t.Errorf("detail =\n%q\nwant\n%q", res.Detail, want)
	}
	if strings.Join(admin.grants, ",") != "PROJ:maloney-bot:PROJECT_WRITE" {
		t.Errorf("grants = %v", admin.grants)
	}
	if strings.Join(admin.deleted, ",") != "PROJ/my-repo#8" {
		t.Errorf("deleted = %v", admin.deleted)
	}
}

func TestOnboardWithoutGrantBotIsSkipped(t *testing.T) {
	admin := &fakeAdmin{hooks: map[string][]map[string]any{"PROJ": {}}}
	res, err := newOnboarder(t, newTeam(whole("PROJ")), admin, &fakeBot{err: statusErr(403, "no")}, Options{}).
		Onboard(context.Background(), Target{Project: "PROJ"})
	if err != nil {
		t.Fatalf("Onboard: %v", err)
	}
	want := "maloney-bot cannot write to it; grant maloney-bot PROJECT_WRITE in Bitbucket or run grant-bot"
	if res.Status != "skipped" || res.Detail != want {
		t.Errorf("detail = %q, want %q", res.Detail, want)
	}
	if len(admin.created) != 0 {
		t.Error("a skipped target was hooked anyway")
	}
}

// A bot that can READ the target but has no write permission cannot open the
// report PR: not onboarded without grant-bot, never healthy.
func TestReadOnlyBotIsNotOnboarded(t *testing.T) {
	admin := &fakeAdmin{
		hooks: map[string][]map[string]any{"PROJ": {}},
		perms: map[string]bitbucket.UserPermission{"PROJ": "PROJECT_READ"},
	}
	res, err := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading("PROJ"), Options{}).
		Onboard(context.Background(), Target{Project: "PROJ"})
	if err != nil {
		t.Fatalf("Onboard: %v", err)
	}
	if res.Status != "skipped" || !strings.Contains(res.Detail, "cannot write to it") {
		t.Errorf("result = %+v, want skipped for a read-only bot", res)
	}

	row, err := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading("PROJ"), Options{}).
		Status(context.Background(), Target{Project: "PROJ"})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if row.BotCanWrite {
		t.Error("a read-only bot reported as able to write")
	}
	if StatusHealthy([]StatusRow{row}) {
		t.Error("an instance whose bot cannot open a PR reported healthy")
	}

	// ADMIN includes WRITE.
	admin.perms["PROJ"] = "PROJECT_ADMIN"
	if row, err := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading("PROJ"), Options{}).
		Status(context.Background(), Target{Project: "PROJ"}); err != nil || !row.BotCanWrite {
		t.Errorf("PROJECT_ADMIN: row = %+v, %v, want able to write", row, err)
	}

	// The permission is read with the CALLER's token. A failure there means
	// "cannot confirm": cannot-write, never an aborted status.
	admin.permErr = map[string]error{"PROJ": statusErr(403, "no admin")}
	if row, err := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading("PROJ"), Options{}).
		Status(context.Background(), Target{Project: "PROJ"}); err != nil || row.BotCanWrite {
		t.Errorf("unreadable permission: row = %+v, %v, want cannot write", row, err)
	}
}

func TestOnboardUpToDateUpdateAndForeign(t *testing.T) {
	ctx := context.Background()
	tm := newTeam(repos("PROJ", "my-repo"))
	target := Target{Project: "PROJ", Repo: "my-repo"}
	cases := []struct {
		name   string
		hook   map[string]any
		status string
		detail string
		diff   string
	}{
		{"up to date", goodHook(nil), "ok", "webhook already up to date", ""},
		{"stale", goodHook(map[string]any{"active": false}), "ok", "webhook updated (id=7)", "active: False -> True"},
		{"foreign", goodHook(map[string]any{"url": "https://old.test/webhooks"}), "failed",
			"'maloney' hook points at another maloney instance (https://old.test/webhooks); gone? remove it with that instance first, else use another name", ""},
	}
	for _, c := range cases {
		admin := &fakeAdmin{hooks: map[string][]map[string]any{
			"PROJ": {}, "PROJ/my-repo": {c.hook}}}
		res, err := newOnboarder(t, tm, admin, botReading("PROJ/my-repo"), Options{NoPrune: true}).Onboard(ctx, target)
		if err != nil {
			t.Fatalf("%s: Onboard: %v", c.name, err)
		}
		if res.Status != c.status || res.Detail != c.detail {
			t.Errorf("%s: %s %q, want %s %q", c.name, res.Status, res.Detail, c.status, c.detail)
		}
		if strings.Join(res.Diff, ",") != c.diff {
			t.Errorf("%s: diff = %v, want %q", c.name, res.Diff, c.diff)
		}
	}
}

// An upsert failure is a failed row carrying the cause.
func TestOnboardUpsertFailure(t *testing.T) {
	ctx := context.Background()
	tm := newTeam(repos("PROJ", "my-repo"))
	target := Target{Project: "PROJ", Repo: "my-repo"}
	for _, c := range []struct {
		hook   map[string]any
		detail string
	}{
		{goodHook(map[string]any{"active": false, "id": "x"}), "upsert webhook: webhook has no numeric id: x"},
	} {
		admin := &fakeAdmin{hooks: map[string][]map[string]any{"PROJ": {}, "PROJ/my-repo": {c.hook}}}
		res, err := newOnboarder(t, tm, admin, botReading("PROJ/my-repo"), Options{}).Onboard(ctx, target)
		if err != nil || res.Status != "failed" || res.Detail != c.detail {
			t.Errorf("result = %+v, %v, want %q", res, err, c.detail)
		}
	}
	admin := &fakeAdmin{
		hooks:    map[string][]map[string]any{"PROJ": {}, "PROJ/my-repo": {}},
		createFn: func() (*bitbucket.Webhook, error) { return nil, statusErr(400, "bad name") },
	}
	res, err := newOnboarder(t, tm, admin, botReading("PROJ/my-repo"), Options{}).Onboard(ctx, target)
	if err != nil || res.Status != "failed" || res.Detail != "upsert webhook HTTP 400: bad name" {
		t.Errorf("result = %+v, %v", res, err)
	}
}

func TestOnboardDryRunWritesNothing(t *testing.T) {
	admin := &fakeAdmin{
		hooks: map[string][]map[string]any{"PROJ": {}},
		repos: map[string][]string{},
	}
	res, err := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading(), Options{GrantBot: true, DryRun: true}).
		Onboard(context.Background(), Target{Project: "PROJ"})
	if err != nil {
		t.Fatalf("Onboard: %v", err)
	}
	if res.Status != "ok" || !strings.HasPrefix(res.Detail, "dry-run: webhook created (id=-1)") {
		t.Errorf("result = %+v", res)
	}
	if len(admin.created) != 0 || len(admin.updated) != 0 || len(admin.deleted) != 0 || len(admin.grants) != 0 {
		t.Errorf("dry run wrote: created=%v updated=%v deleted=%v grants=%v",
			admin.created, admin.updated, admin.deleted, admin.grants)
	}
}

// A failed prune annotates the result but never fails it.
func TestOnboardPruneFailureIsANoteNotAFailure(t *testing.T) {
	admin := &fakeAdmin{
		hooks:    map[string][]map[string]any{"PROJ": {goodHook(nil)}},
		reposErr: map[string]error{"PROJ": statusErr(500, "boom")},
	}
	res, err := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading("PROJ"), Options{}).
		Onboard(context.Background(), Target{Project: "PROJ"})
	if err != nil {
		t.Fatalf("Onboard: %v", err)
	}
	if res.Status != "ok" || !strings.Contains(res.Detail, "prune of repo hooks failed:") {
		t.Errorf("result = %+v", res)
	}
}

func TestOnboardNotOwnedIsSkipped(t *testing.T) {
	res, err := newOnboarder(t, newTeam(whole("PROJ")), &fakeAdmin{}, botReading(), Options{}).
		Onboard(context.Background(), Target{Project: "OTHER"})
	if err != nil || res.Status != "skipped" || res.Detail != "not held by this team; claim it first (projects in the body)" {
		t.Errorf("result = %+v, %v", res, err)
	}
}

func TestRemove(t *testing.T) {
	ctx := context.Background()
	target := Target{Project: "PROJ"}
	cases := []struct {
		name     string
		hooks    []map[string]any
		err      error
		deleteFn func(string, string, int) error
		status   string
		detail   string
		delete   string
	}{
		{name: "ours", hooks: []map[string]any{goodHook(nil)}, status: "ok",
			detail: "webhook removed: id=7", delete: "PROJ#7"},
		{name: "foreign", hooks: []map[string]any{goodHook(map[string]any{"url": "https://old.test/webhooks"})},
			status: "skipped",
			detail: "'maloney' webhook points at another maloney instance (https://old.test/webhooks), left alone"},
		{name: "absent", hooks: []map[string]any{}, status: "skipped",
			detail: "no 'maloney' webhook found"},
		{name: "list fails", err: statusErr(500, "boom"), status: "failed",
			detail: "list webhooks HTTP 500: boom"},
		{name: "list unreachable", err: transportErr("dial tcp: timeout"), status: "failed",
			detail: "list webhooks: dial tcp: timeout"},
		{name: "delete fails", hooks: []map[string]any{goodHook(nil)},
			deleteFn: func(string, string, int) error { return statusErr(500, "no") },
			status:   "failed", detail: "delete webhook HTTP 500: no"},
		{name: "delete unreachable", hooks: []map[string]any{goodHook(nil)},
			deleteFn: func(string, string, int) error { return transportErr("reset") },
			status:   "failed", detail: "delete webhook: reset"},
	}
	for _, c := range cases {
		admin := &fakeAdmin{hooks: map[string][]map[string]any{}, hookErr: map[string]error{}, deleteFn: c.deleteFn}
		if c.err != nil {
			admin.hookErr["PROJ"] = c.err
		} else {
			admin.hooks["PROJ"] = c.hooks
		}
		res, err := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading("PROJ"), Options{}).Remove(ctx, target)
		if err != nil {
			t.Fatalf("%s: Remove: %v", c.name, err)
		}
		if res.Status != c.status || res.Detail != c.detail {
			t.Errorf("%s: %s %q, want %s %q", c.name, res.Status, res.Detail, c.status, c.detail)
		}
		if strings.Join(admin.deleted, ",") != c.delete {
			t.Errorf("%s: deleted = %v, want %q", c.name, admin.deleted, c.delete)
		}
	}

	// A hook of ours without an id escapes to Run.
	admin := &fakeAdmin{hooks: map[string][]map[string]any{"PROJ": {goodHook(map[string]any{"id": nil})}}}
	if _, err := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading(), Options{}).Remove(ctx, target); err == nil {
		t.Error("a hook without an id was removed")
	}
}

// A dry-run remove reports the id it would have deleted and deletes nothing.
func TestRemoveDryRun(t *testing.T) {
	admin := &fakeAdmin{hooks: map[string][]map[string]any{"PROJ": {goodHook(nil)}}}
	res, err := newOnboarder(t, newTeam(whole("PROJ")), admin, botReading("PROJ"), Options{DryRun: true}).
		Remove(context.Background(), Target{Project: "PROJ"})
	if err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if res.Status != "ok" || res.Detail != "dry-run: would remove webhook id=7" {
		t.Errorf("result = %+v", res)
	}
	if len(admin.deleted) != 0 {
		t.Errorf("dry run deleted %v", admin.deleted)
	}
}

func TestRunOneFailureDoesNotAbortTheRest(t *testing.T) {
	tm := newTeam(repos("PROJ", "my-repo", "other"))
	admin := &fakeAdmin{
		hooks: map[string][]map[string]any{
			"PROJ":       {},
			"PROJ/other": {goodHook(nil)},
		},
		hookErr: map[string]error{"PROJ/my-repo": statusErr(401, "no")},
	}
	targets, err := TargetsFor(tm, nil)
	if err != nil {
		t.Fatalf("TargetsFor: %v", err)
	}
	o := newOnboarder(t, tm, admin, botReading("PROJ/my-repo", "PROJ/other"), Options{})
	_, results, text, healthy := Run(context.Background(), o, ActionOnboard, targets)

	if len(results) != 2 || results[0].Status != "failed" || results[1].Status != "ok" {
		t.Fatalf("results = %+v", results)
	}
	if healthy {
		t.Error("a failed row reported healthy")
	}
	if text != RenderResults(results) {
		t.Error("text does not match the rendered results")
	}
	if !strings.Contains(text, "PROJ/my-repo") || !strings.Contains(text, "HTTP 401") {
		t.Errorf("text =\n%s", text)
	}
}

// Run keeps the target order it was given, and is sequential.
func TestRunIsSequentialAndOrdered(t *testing.T) {
	tm := newTeam(repos("PROJ", "a", "b", "c"))
	admin := &fakeAdmin{hooks: map[string][]map[string]any{
		"PROJ": {}, "PROJ/a": {}, "PROJ/b": {}, "PROJ/c": {}}}
	targets, _ := TargetsFor(tm, nil)
	o := newOnboarder(t, tm, admin, botReading("PROJ/a", "PROJ/b", "PROJ/c"), Options{})
	_, results, _, _ := Run(context.Background(), o, ActionOnboard, targets)
	for i, want := range []string{"a", "b", "c"} {
		if results[i].Target.Repo != want {
			t.Errorf("result %d = %s, want %s", i, results[i].Target.Repo, want)
		}
	}
	if admin.maxInFlight.Load() != 1 {
		t.Errorf("Run overlapped %d listings; it must be sequential", admin.maxInFlight.Load())
	}

	_, results, _, healthy := Run(context.Background(), o, ActionRemove, targets)
	if len(results) != 3 || !healthy || results[0].Detail != "no 'maloney' webhook found" {
		t.Errorf("remove results = %+v", results)
	}
}

// httpDetail carries the response body, capped at 200 runes, not bytes.
func TestHTTPDetail(t *testing.T) {
	if got := httpDetail(statusErr(401, "not permitted")); got != "HTTP 401: not permitted" {
		t.Errorf("httpDetail = %q", got)
	}
	long := httpDetail(statusErr(500, strings.Repeat("ä", 300)))
	if n := len([]rune(long)); n != len("HTTP 500: ")+200 {
		t.Errorf("body not capped at 200 runes: %d", n)
	}
	if got := httpDetail(transportErr("dial")); got != "dial" {
		t.Errorf("httpDetail(transport) = %q", got)
	}
}
