package bitbucket

import (
	"context"
	"net/http"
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
		URL:                     "https://maloney.example.com/webhooks/bitbucket/platform",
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
	f, c := newFake(t, jsonReply(200, `{}`))
	admin := c.WithToken("admin-token")

	if err := admin.GetProject(context.Background(), "PROJ"); err != nil {
		t.Fatal(err)
	}
	wantCall(t, f.last(), http.MethodGet, "/rest/api/1.0/projects/PROJ")
	if got := f.last().Header.Get("Authorization"); got != "Bearer admin-token" {
		t.Errorf("Authorization = %q, want the admin token", got)
	}
	if err := c.GetProject(context.Background(), "PROJ"); err != nil {
		t.Fatal(err)
	}
	if got := f.last().Header.Get("Authorization"); got != "Bearer test-token" {
		t.Errorf("Authorization = %q, want the original token unchanged", got)
	}
	if admin.BotUsername() != c.BotUsername() {
		t.Errorf("bot username changed: %q", admin.BotUsername())
	}
}
