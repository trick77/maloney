package bitbucket

import (
	"context"
	"maps"
	"net/http"
	"reflect"
	"testing"

	"github.com/trick77/maloney/internal/forge"
)

// --- webhooks and permissions ------------------------------------------------

// A wrong webhook path fails on the real server alone.
func TestWebhookPaths(t *testing.T) {
	f, c := newFake(t, jsonReply(200, `{"id":11,"values":[],"isLastPage":true}`))
	ctx := context.Background()
	if _, err := c.ListWebhooks(ctx, "PROJ", ""); err != nil {
		t.Fatal(err)
	}
	wantCall(t, f.last(), http.MethodGet, "/rest/api/1.0/projects/PROJ/webhooks")
	if _, err := c.ListWebhooks(ctx, "PROJ", "my-repo"); err != nil {
		t.Fatal(err)
	}
	wantCall(t, f.last(), http.MethodGet, "/rest/api/1.0/projects/PROJ/repos/my-repo/webhooks")
	if _, err := c.UpdateWebhook(ctx, "PROJ", "r", 11, Webhook{Name: "maloney"}); err != nil {
		t.Fatal(err)
	}
	wantCall(t, f.last(), http.MethodPut, "/rest/api/1.0/projects/PROJ/repos/r/webhooks/11")
	if err := c.DeleteWebhook(ctx, "PROJ", "", 11); err != nil {
		t.Fatal(err)
	}
	wantCall(t, f.last(), http.MethodDelete, "/rest/api/1.0/projects/PROJ/webhooks/11")
}

// The listing walks every page and keeps the hooks as Bitbucket sent them.
func TestListWebhooksPages(t *testing.T) {
	f, c := newFake(t, replies(
		`{"values":[{"id":1,"name":"a","active":null}],"isLastPage":false,"nextPageStart":1}`,
		`{"values":[{"id":2,"name":"b"}],"isLastPage":true}`,
	))
	hooks, err := c.ListWebhooks(context.Background(), "PROJ", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(hooks) != 2 || hooks[0]["name"] != "a" || hooks[1]["id"] != float64(2) {
		t.Errorf("hooks = %v", hooks)
	}
	if v, present := hooks[0]["active"]; !present || v != nil {
		t.Errorf("active = %v (present %t), want an explicit null", v, present)
	}
	if f.calls() != 2 {
		t.Errorf("calls = %d, want 2 pages", f.calls())
	}
}

func TestListWebhooksError(t *testing.T) {
	_, c := newFake(t, jsonReply(403, `{"errors":[{"message":"no"}]}`))
	if _, err := c.ListWebhooks(context.Background(), "PROJ", ""); forge.Status(err) != 403 {
		t.Errorf("err = %v, want the 403", err)
	}
}

func TestCreateWebhookBody(t *testing.T) {
	f, c := newFake(t, jsonReply(201, `{"id":11,"name":"maloney"}`))
	body := Webhook{
		Name:                    "maloney",
		URL:                     "https://maloney.example.com/webhooks/platform",
		Active:                  true,
		Events:                  []string{"pr:declined", "pr:merged"},
		SSLVerificationRequired: true,
	}
	body.Configuration.Secret = "s3cret"

	got, err := c.CreateWebhook(context.Background(), "PROJ", "", body)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != 11 {
		t.Errorf("id = %d, want 11", got.ID)
	}
	wantCall(t, f.last(), http.MethodPost, "/rest/api/1.0/projects/PROJ/webhooks")
	sent := f.last().Body
	if sent["name"] != "maloney" || sent["active"] != true || sent["sslVerificationRequired"] != true {
		t.Errorf("body = %v", sent)
	}
	if _, present := sent["id"]; present {
		t.Errorf("body carries an id: %v", sent)
	}
	cfg, _ := sent["configuration"].(map[string]any)
	if cfg["secret"] != "s3cret" {
		t.Errorf("configuration = %v", cfg)
	}
	if events, _ := sent["events"].([]any); len(events) != 2 {
		t.Errorf("events = %v", sent["events"])
	}
}

func TestCreateAndUpdateWebhookErrors(t *testing.T) {
	_, c := newFake(t, jsonReply(400, `bad`))
	if _, err := c.CreateWebhook(context.Background(), "PROJ", "", Webhook{}); forge.Status(err) != 400 {
		t.Errorf("create err = %v", err)
	}
	if _, err := c.UpdateWebhook(context.Background(), "PROJ", "", 1, Webhook{}); forge.Status(err) != 400 {
		t.Errorf("update err = %v", err)
	}
}

// Bitbucket takes the grant as query parameters, not a JSON body.
func TestGrantUserPermissionUsesQueryParams(t *testing.T) {
	f, c := newFake(t, jsonReply(204, ``))
	if err := c.GrantUserPermission(context.Background(), "PROJ", "", "bot-user", "PROJECT_WRITE"); err != nil {
		t.Fatal(err)
	}
	wantCall(t, f.last(), http.MethodPut, "/rest/api/1.0/projects/PROJ/permissions/users")
	wantQuery(t, f.last(), "name", "bot-user")
	wantQuery(t, f.last(), "permission", "PROJECT_WRITE")
	if f.last().Body != nil {
		t.Errorf("body = %v, want none", f.last().Body)
	}
}

// filter is a substring match over users, so the answer can carry several
// rows and the wanted one need not be first: values[0] would read another
// user's permission as the bot's.
func TestUserPermissionOnMatchesTheUserExactly(t *testing.T) {
	f, c := newFake(t, jsonReply(200, `{"values":[
		{"user":{"name":"maloney-ci"},"permission":"REPO_ADMIN"},
		{"user":{"name":"MALONEY"},"permission":"REPO_WRITE"}
	],"isLastPage":true}`))
	got, err := c.UserPermissionOn(context.Background(), "PROJ", "r", "maloney")
	if err != nil {
		t.Fatal(err)
	}
	if got != "REPO_WRITE" {
		t.Errorf("permission = %q, want REPO_WRITE", got)
	}
	wantCall(t, f.last(), http.MethodGet, "/rest/api/1.0/projects/PROJ/repos/r/permissions/users")
	wantQuery(t, f.last(), "filter", "maloney")
}

// A repo's own listing carries only what was granted on it: a bot with
// PROJECT_WRITE appears in none of the project's repo listings.
func TestUserPermissionOnFallsBackToTheProject(t *testing.T) {
	f, c := newFake(t, replies(
		`{"values":[],"isLastPage":true}`,
		`{"values":[{"user":{"name":"maloney"},"permission":"PROJECT_WRITE"}],"isLastPage":true}`,
	))
	got, err := c.UserPermissionOn(context.Background(), "PROJ", "my-repo", "maloney")
	if err != nil {
		t.Fatal(err)
	}
	if got != "PROJECT_WRITE" {
		t.Errorf("permission = %q, want PROJECT_WRITE inherited from the project", got)
	}
	if f.calls() != 2 {
		t.Fatalf("made %d calls, want the repo then the project", f.calls())
	}
	wantCall(t, f.at(1), http.MethodGet, "/rest/api/1.0/projects/PROJ/permissions/users")
}

// The wanted row can sit past the first page.
func TestUserPermissionOnFollowsPages(t *testing.T) {
	f, c := newFake(t, replies(
		`{"values":[{"user":{"name":"maloney-ci"},"permission":"REPO_READ"}],"isLastPage":false,"nextPageStart":100}`,
		`{"values":[{"user":{"name":"maloney"},"permission":"REPO_WRITE"}],"isLastPage":true}`,
	))
	got, err := c.UserPermissionOn(context.Background(), "PROJ", "my-repo", "maloney")
	if err != nil {
		t.Fatal(err)
	}
	if got != "REPO_WRITE" {
		t.Errorf("permission = %q, want the match on page two", got)
	}
	wantQuery(t, f.at(1), "start", "100")
}

// No row anywhere is no permission, not an error; a failed listing is one.
func TestUserPermissionOnNoneAndError(t *testing.T) {
	_, c := newFake(t, jsonReply(200, `{"values":[],"isLastPage":true}`))
	if got, err := c.UserPermissionOn(context.Background(), "PROJ", "r", "maloney"); err != nil || got != "" {
		t.Errorf("none: %q, %v", got, err)
	}
	_, c = newFake(t, jsonReply(401, ``))
	if _, err := c.UserPermissionOn(context.Background(), "PROJ", "r", "maloney"); forge.Status(err) != 401 {
		t.Errorf("err = %v, want the 401", err)
	}
}

// ADMIN includes WRITE.
func TestUserPermissionCanWrite(t *testing.T) {
	for _, c := range []struct {
		perm UserPermission
		want bool
	}{
		{"PROJECT_WRITE", true},
		{"REPO_ADMIN", true},
		{"REPO_READ", false},
		{"", false},
	} {
		if got := c.perm.CanWrite(); got != c.want {
			t.Errorf("%q.CanWrite() = %v, want %v", c.perm, got, c.want)
		}
	}
}

// WithToken swaps the identity for one request's admin calls and leaves the
// original client's token alone.
func TestWithTokenSwapsAuthorization(t *testing.T) {
	f, c := newFake(t, jsonReply(200, `{"values":[],"isLastPage":true}`))
	admin := c.WithToken("admin-token")

	if _, err := admin.Hooks(context.Background(), "PROJ", ""); err != nil {
		t.Fatal(err)
	}
	wantCall(t, f.last(), http.MethodGet, "/rest/api/1.0/projects/PROJ/webhooks")
	if got := f.last().Header.Get("Authorization"); got != "Bearer admin-token" {
		t.Errorf("Authorization = %q, want the admin token", got)
	}
	if err := c.GetProject(context.Background(), "PROJ"); err != nil {
		t.Fatal(err)
	}
	if got := f.last().Header.Get("Authorization"); got != "Bearer test-token" {
		t.Errorf("Authorization = %q, want the original token unchanged", got)
	}
	if got := admin.(*Client).BotUsername(); got != c.BotUsername() {
		t.Errorf("bot username changed: %q", got)
	}
}

// The bot's refused requests are failures, those on a caller's token are not.
func TestWithTokenRefusalNotReported(t *testing.T) {
	_, c := newFake(t, jsonReply(403, `{}`))
	var got []forge.Failure
	c.OnFailure(func(_ context.Context, f forge.Failure) { got = append(got, f) })
	if _, err := c.WithToken("admin-token").Hooks(t.Context(), "PROJ", ""); forge.Status(err) != http.StatusForbidden {
		t.Fatalf("Hooks on the admin's token = %v, want the 403", err)
	}
	if len(got) != 0 {
		t.Errorf("failures = %+v, want none for the caller's token", got)
	}
	if err := c.GetProject(t.Context(), "PROJ"); forge.Status(err) != http.StatusForbidden {
		t.Fatalf("GetProject = %v, want the 403", err)
	}
	if len(got) != 1 || got[0].Status != http.StatusForbidden {
		t.Errorf("failures = %+v, want the bot's 403", got)
	}
}

// --- forge.Admin -------------------------------------------------------------

const teamHookURL = "https://maloney.test/webhooks/platform"

// Hooks keeps what Bitbucket sent next to the fields read from it; a field
// of another type reads as absent.
func TestHooks(t *testing.T) {
	_, c := newFake(t, jsonReply(200, `{"values":[
		{"id":7,"name":"maloney","url":"https://m.test/x","active":null},
		{"id":"x","name":null,"url":3}
	],"isLastPage":true}`))
	hooks, err := c.Hooks(context.Background(), "PROJ", "r")
	if err != nil || len(hooks) != 2 {
		t.Fatalf("hooks = %+v, %v", hooks, err)
	}
	if h := hooks[0]; h.ID != 7 || h.Name != "maloney" || h.URL != "https://m.test/x" {
		t.Errorf("hook = %+v", h)
	}
	if v, present := hooks[0].Raw["active"]; !present || v != nil {
		t.Errorf("raw active = %v (present %t), want an explicit null", v, present)
	}
	if h := hooks[1]; h.ID != 0 || h.Name != "" || h.URL != "" || h.Raw["id"] != "x" {
		t.Errorf("odd hook = %+v", h)
	}
	_, c = newFake(t, jsonReply(403, ``))
	if _, err := c.Hooks(context.Background(), "PROJ", "r"); forge.Status(err) != 403 {
		t.Errorf("err = %v, want the 403", err)
	}
}

// The body sent carries the team's secret and exactly the events maloney
// handles, on create and on update.
func TestCreateUpdateDeleteHook(t *testing.T) {
	f, c := newFake(t, jsonReply(200, `{"id":11}`))
	ctx := context.Background()
	spec := forge.HookSpec{Name: "maloney", URL: teamHookURL, Secret: "s3cret"}
	wantBody := map[string]any{
		"name": "maloney", "url": teamHookURL, "active": true, "sslVerificationRequired": true,
		"events":        []any{"pr:comment:added", "pr:declined", "pr:deleted", "pr:merged"},
		"configuration": map[string]any{"secret": "s3cret"},
	}
	id, err := c.CreateHook(ctx, "PROJ", "", spec)
	if err != nil || id != 11 {
		t.Fatalf("create = %d, %v", id, err)
	}
	wantCall(t, f.last(), http.MethodPost, "/rest/api/1.0/projects/PROJ/webhooks")
	if !reflect.DeepEqual(f.last().Body, wantBody) {
		t.Errorf("create body = %v, want %v", f.last().Body, wantBody)
	}
	if err := c.UpdateHook(ctx, "PROJ", "r", 11, spec); err != nil {
		t.Fatal(err)
	}
	wantCall(t, f.last(), http.MethodPut, "/rest/api/1.0/projects/PROJ/repos/r/webhooks/11")
	if !reflect.DeepEqual(f.last().Body, wantBody) {
		t.Errorf("update body = %v, want %v", f.last().Body, wantBody)
	}
	if err := c.DeleteHook(ctx, "PROJ", "r", 11); err != nil {
		t.Fatal(err)
	}
	wantCall(t, f.last(), http.MethodDelete, "/rest/api/1.0/projects/PROJ/repos/r/webhooks/11")

	_, c = newFake(t, jsonReply(400, `bad`))
	if _, err := c.CreateHook(ctx, "PROJ", "", spec); forge.Status(err) != 400 {
		t.Errorf("create err = %v", err)
	}
	if err := c.UpdateHook(ctx, "PROJ", "", 1, spec); forge.Status(err) != 400 {
		t.Errorf("update err = %v", err)
	}
}

func TestAccess(t *testing.T) {
	for label, canWrite := range map[string]bool{"REPO_WRITE": true, "REPO_READ": false} {
		_, c := newFake(t, jsonReply(200, `{"values":[{"user":{"name":"bot"},"permission":"`+label+`"}],"isLastPage":true}`))
		got, err := c.Access(context.Background(), "PROJ", "r", "bot")
		if want := (forge.Access{CanWrite: canWrite, Label: label}); err != nil || got != want {
			t.Errorf("access = %+v, %v, want %+v", got, err, want)
		}
	}
	_, c := newFake(t, jsonReply(401, ``))
	if _, err := c.Access(context.Background(), "PROJ", "r", "bot"); forge.Status(err) != 401 {
		t.Errorf("err = %v, want the 401", err)
	}
}

func TestGrantWrite(t *testing.T) {
	f, c := newFake(t, jsonReply(204, ``))
	for repo, want := range map[string]string{"": "PROJECT_WRITE", "r": "REPO_WRITE"} {
		label, err := c.GrantWrite(context.Background(), "PROJ", repo, "bot")
		if err != nil || label != want {
			t.Errorf("grant on %q = %q, %v, want %s", repo, label, err, want)
		}
		wantQuery(t, f.last(), "permission", want)
		wantQuery(t, f.last(), "name", "bot")
	}
	_, c = newFake(t, jsonReply(403, ``))
	if _, err := c.GrantWrite(context.Background(), "PROJ", "r", "bot"); forge.Status(err) != 403 {
		t.Errorf("err = %v, want the 403", err)
	}
}

// goodHook is a hook that needs no changes, with the given overrides applied.
func goodHook(over map[string]any) map[string]any {
	h := map[string]any{
		"id": float64(7), "name": "maloney", "url": teamHookURL, "active": true,
		"events":                  []any{"pr:comment:added", "pr:declined", "pr:deleted", "pr:merged"},
		"configuration":           map[string]any{"secret": "x"},
		"sslVerificationRequired": true,
	}
	maps.Copy(h, over)
	return h
}

// Every drift string is golden: these go into operator-facing messages, so a
// reworded one is a behavior change and must fail here.
func TestHookDrift(t *testing.T) {
	_, client := newFake(t, jsonReply(200, `{}`))
	cases := []struct {
		name string
		hook map[string]any
		want []string
	}{
		{"up to date", goodHook(nil), []string{}},
		{"empty hook", map[string]any{}, []string{
			"url: None -> 'https://maloney.test/webhooks/platform'",
			"events: missing=['pr:comment:added', 'pr:declined', 'pr:deleted', 'pr:merged'] extra=[]",
			"configuration.secret: (unset) -> (set)",
		}},
		{"stale events and no secret", goodHook(map[string]any{
			"events": []any{"pr:merged", "pr:opened"}, "configuration": map[string]any{},
		}), []string{
			"events: missing=['pr:comment:added', 'pr:declined', 'pr:deleted'] extra=['pr:opened']",
			"configuration.secret: (unset) -> (set)",
		}},
		{"inactive", goodHook(map[string]any{"active": false}), []string{"active: False -> True"}},
		{"active null", goodHook(map[string]any{"active": nil}), []string{"active: False -> True"}},
		{"ssl off", goodHook(map[string]any{"sslVerificationRequired": false}),
			[]string{"sslVerificationRequired: False -> True"}},
		{"wrong url", goodHook(map[string]any{"url": "https://old.test/webhooks/p"}),
			[]string{"url: 'https://old.test/webhooks/p' -> 'https://maloney.test/webhooks/platform'"}},
		{"url not a string", goodHook(map[string]any{"url": float64(3)}),
			[]string{"url: 3 -> 'https://maloney.test/webhooks/platform'"}},
		{"url with a quote", goodHook(map[string]any{"url": "https://o'ld"}),
			[]string{`url: "https://o'ld" -> 'https://maloney.test/webhooks/platform'`}},
		// Order in the events list is irrelevant: the compare is a set.
		{"events reordered", goodHook(map[string]any{
			"events": []any{"pr:merged", "pr:deleted", "pr:declined", "pr:comment:added"}}), []string{}},
	}
	for _, c := range cases {
		got := client.HookDrift(forge.Hook{Raw: c.hook}, forge.HookSpec{Name: "maloney", URL: teamHookURL, Secret: "s"})
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: drift =\n%#v\nwant\n%#v", c.name, got, c.want)
		}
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

func TestIsTruthy(t *testing.T) {
	for _, c := range []struct {
		v    any
		want bool
	}{
		{nil, false}, {false, false}, {true, true}, {"", false}, {"x", true},
		{float64(0), false}, {float64(1), true}, {[]any{}, false}, {[]any{1}, true},
		{map[string]any{}, false}, {map[string]any{"a": 1}, true}, {struct{}{}, true},
	} {
		if got := isTruthy(c.v); got != c.want {
			t.Errorf("isTruthy(%#v) = %t, want %t", c.v, got, c.want)
		}
	}
}
