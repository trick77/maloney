package bitbucket

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/trick77/maloney/internal/forge"
)

// Onboarding's endpoints: webhooks and permissions, which need admin rights
// on the target, so they run on a team admin's own token (WithToken), plus
// the reachability proof the team's bot runs on its own.

var _ forge.Admin = (*Client)(nil)

// hookEvents are the events the hook subscribes to, exactly these: a comment
// added (a reply that mutes a finding) and a PR declined, merged or deleted
// (the report PR closed).
var hookEvents = []string{eventCommentAdded, eventDeclined, eventDeleted, eventMerged}

// WithToken is a copy of the client that sends token instead of the team
// account's: a team admin's own token, for one onboarding request and then
// dropped. The transport (and its pool) is shared, a refusal of the token
// reported to nobody (forge.Transport.ForCaller); the token is never logged.
func (c *Client) WithToken(token string) forge.Admin {
	clone, hc := *c, *c.http
	hc.Transport = c.transport.ForCaller()
	clone.token, clone.http = token, &hc
	return &clone
}

// Hooks is ListWebhooks as forge hooks. A hook without a numeric id has ID 0.
func (c *Client) Hooks(ctx context.Context, project, repo string) ([]forge.Hook, error) {
	raw, err := c.ListWebhooks(ctx, project, repo)
	if err != nil {
		return nil, err
	}
	hooks := make([]forge.Hook, len(raw))
	for i, m := range raw {
		id, _ := m["id"].(float64)
		name, _ := m["name"].(string)
		u, _ := m["url"].(string)
		hooks[i] = forge.Hook{ID: int(id), Name: name, URL: u, Raw: m}
	}
	return hooks, nil
}

// HookDrift lists what h would have to change to match spec. The order is
// fixed and part of the user-facing text. Empty means h is up to date.
func (c *Client) HookDrift(h forge.Hook, spec forge.HookSpec) []string {
	diffs := []string{}
	if u, ok := h.Raw["url"].(string); !ok || u != spec.URL {
		var was string
		switch {
		case ok:
			was = quoted(u)
		case h.Raw["url"] == nil:
			was = "None"
		default:
			was = fmt.Sprintf("%v", h.Raw["url"])
		}
		diffs = append(diffs, fmt.Sprintf("url: %s -> %s", was, quoted(spec.URL)))
	}

	existing := map[string]bool{}
	if evs, ok := h.Raw["events"].([]any); ok {
		for _, e := range evs {
			if s, ok := e.(string); ok {
				existing[s] = true
			}
		}
	}
	var missing, extra []string
	for _, e := range hookEvents {
		if !existing[e] {
			missing = append(missing, e)
		}
	}
	for e := range existing {
		if !slices.Contains(hookEvents, e) {
			extra = append(extra, e)
		}
	}
	if len(missing) > 0 || len(extra) > 0 {
		sort.Strings(missing)
		sort.Strings(extra)
		diffs = append(diffs, fmt.Sprintf("events: missing=%s extra=%s", quotedList(missing), quotedList(extra)))
	}

	// Absent means true: Bitbucket omits neither, but a hand-made body might.
	if v, present := h.Raw["active"]; present && !isTruthy(v) {
		diffs = append(diffs, "active: False -> True")
	}
	if v, present := h.Raw["sslVerificationRequired"]; present && !isTruthy(v) {
		diffs = append(diffs, "sslVerificationRequired: False -> True")
	}
	// Bitbucket never returns the stored secret, so only its absence is
	// visible; a secret-only change needs remove + onboard.
	if !isTruthy(h.Raw["configuration"]) {
		diffs = append(diffs, "configuration.secret: (unset) -> (set)")
	}
	return diffs
}

// CreateHook registers spec's webhook and returns its id.
func (c *Client) CreateHook(ctx context.Context, project, repo string, spec forge.HookSpec) (int, error) {
	created, err := c.CreateWebhook(ctx, project, repo, webhookBody(spec))
	if err != nil {
		return 0, err
	}
	return created.ID, nil
}

// UpdateHook replaces a webhook's settings with spec's.
func (c *Client) UpdateHook(ctx context.Context, project, repo string, id int, spec forge.HookSpec) error {
	_, err := c.UpdateWebhook(ctx, project, repo, id, webhookBody(spec))
	return err
}

// DeleteHook removes a webhook.
func (c *Client) DeleteHook(ctx context.Context, project, repo string, id int) error {
	return c.DeleteWebhook(ctx, project, repo, id)
}

// Access is UserPermissionOn as forge access.
func (c *Client) Access(ctx context.Context, project, repo, username string) (forge.Access, error) {
	perm, err := c.UserPermissionOn(ctx, project, repo, username)
	if err != nil {
		return forge.Access{}, err
	}
	return forge.Access{CanWrite: perm.CanWrite(), Label: string(perm)}, nil
}

// GrantWrite gives username PROJECT_WRITE on a project, REPO_WRITE on a
// repo, and returns that word.
func (c *Client) GrantWrite(ctx context.Context, project, repo, username string) (string, error) {
	permission := "REPO_WRITE"
	if repo == "" {
		permission = "PROJECT_WRITE"
	}
	if err := c.GrantUserPermission(ctx, project, repo, username, permission); err != nil {
		return "", err
	}
	return permission, nil
}

func webhookBody(spec forge.HookSpec) Webhook {
	w := Webhook{
		Name:                    spec.Name,
		URL:                     spec.URL,
		Active:                  true,
		Events:                  slices.Clone(hookEvents),
		SSLVerificationRequired: true,
	}
	w.Configuration.Secret = spec.Secret
	return w
}

// quoted renders a string for the drift texts: single quotes, switching to
// double quotes when the value holds a single quote and no double, otherwise
// backslash-escaping the inner quote.
func quoted(s string) string {
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		return `"` + s + `"`
	}
	return "'" + strings.ReplaceAll(s, "'", `\'`) + "'"
}

// quotedList renders a string slice as ['a', 'b'], each entry through quoted.
func quotedList(items []string) string {
	parts := make([]string, len(items))
	for i, s := range items {
		parts[i] = quoted(s)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// isTruthy reports whether a JSON-decoded value is non-empty: nil, false, "",
// 0 and an empty list or map are falsey, everything else truthy. A null must
// read the same as false in the active/ssl checks.
func isTruthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case float64:
		return t != 0
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	}
	return true
}

// GetProject reads a project, to prove it exists and the token can read it.
// The body is not decoded: the answer is the status alone.
func (c *Client) GetProject(ctx context.Context, project string) error {
	return c.do(ctx, http.MethodGet, targetPath(project, ""), nil, nil, nil)
}

// Webhook is a webhook as Bitbucket stores it.
type Webhook struct {
	ID            int      `json:"id,omitempty"`
	Name          string   `json:"name"`
	URL           string   `json:"url"`
	Active        bool     `json:"active"`
	Events        []string `json:"events"`
	Configuration struct {
		Secret string `json:"secret,omitempty"`
	} `json:"configuration"`
	SSLVerificationRequired bool `json:"sslVerificationRequired"`
}

// ListWebhooks is every webhook on a project (repo == "") or one repo, as
// Bitbucket returns them. Raw maps, not Webhook: a field that is absent or
// null reads differently from false when the hook is compared to the wanted
// one. Needs admin on the target, so a listing that works proves it.
func (c *Client) ListWebhooks(ctx context.Context, project, repo string) ([]map[string]any, error) {
	var out []map[string]any
	err := walkPages(ctx, c, targetPath(project, repo)+"/webhooks", nil, func(p pageOf[map[string]any]) bool {
		out = append(out, p.Values...)
		return false
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// CreateWebhook registers a webhook and returns it with its assigned id.
func (c *Client) CreateWebhook(ctx context.Context, project, repo string, body Webhook) (*Webhook, error) {
	var out Webhook
	if err := c.do(ctx, http.MethodPost, targetPath(project, repo)+"/webhooks", nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateWebhook replaces a webhook's settings.
func (c *Client) UpdateWebhook(ctx context.Context, project, repo string, webhookID int, body Webhook) (*Webhook, error) {
	var out Webhook
	path := fmt.Sprintf("%s/webhooks/%d", targetPath(project, repo), webhookID)
	if err := c.do(ctx, http.MethodPut, path, nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteWebhook removes a webhook.
func (c *Client) DeleteWebhook(ctx context.Context, project, repo string, webhookID int) error {
	path := fmt.Sprintf("%s/webhooks/%d", targetPath(project, repo), webhookID)
	return c.do(ctx, http.MethodDelete, path, nil, nil, nil)
}

// GrantUserPermission gives username a permission (PROJECT_WRITE,
// REPO_WRITE) on the target. Needs admin rights there. Bitbucket takes it as
// query parameters, not a body.
func (c *Client) GrantUserPermission(ctx context.Context, project, repo, username, permission string) error {
	query := url.Values{"name": {username}, "permission": {permission}}
	return c.do(ctx, http.MethodPut, targetPath(project, repo)+"/permissions/users", query, nil, nil)
}

// UserPermission is a user's effective permission on a target, "" when the
// user has none there. The names are Bitbucket's: PROJECT_READ /
// PROJECT_WRITE / PROJECT_ADMIN on a project, REPO_READ / REPO_WRITE /
// REPO_ADMIN on a repository.
type UserPermission string

// CanWrite reports whether the permission allows creating a branch and
// opening a PR. ADMIN includes WRITE; READ and "" do not.
func (p UserPermission) CanWrite() bool {
	return strings.HasSuffix(string(p), "_WRITE") || strings.HasSuffix(string(p), "_ADMIN")
}

// UserPermissionOn reads username's effective permission on the target: the
// one granted on the target itself or, for a repository, inherited from its
// project. Reading another user's permissions needs admin on the target.
//
// The project fallback matters: a repository's listing carries only what was
// granted on that repository. A bot holding PROJECT_WRITE, which grant-bot
// grants for a whole-project target, appears in none of its repos' listings.
//
// A permission granted to a group the user belongs to is not visible here;
// that needs the group listings and the user's membership, which the token
// may not read. Such a user reads as unable to write: an unhealthy status,
// never a silent failure.
func (c *Client) UserPermissionOn(ctx context.Context, project, repo, username string) (UserPermission, error) {
	if repo != "" {
		perm, err := c.userPermissionAt(ctx, targetPath(project, repo), username)
		if err != nil || perm != "" {
			return perm, err
		}
	}
	return c.userPermissionAt(ctx, targetPath(project, ""), username)
}

// userPermissionAt reads one permission listing. filter is a substring match
// over users, so the wanted row need not be first, nor on the first page; the
// pages are walked until it is found. No row is no permission, not an error.
func (c *Client) userPermissionAt(ctx context.Context, path, username string) (UserPermission, error) {
	type row struct {
		User struct {
			Name string `json:"name"`
		} `json:"user"`
		Permission string `json:"permission"`
	}
	var perm UserPermission
	err := walkPages(ctx, c, path+"/permissions/users", url.Values{"filter": {username}}, func(p pageOf[row]) bool {
		for _, v := range p.Values {
			if strings.EqualFold(v.User.Name, username) {
				perm = UserPermission(v.Permission)
				return true
			}
		}
		return false
	})
	if err != nil {
		return "", err
	}
	return perm, nil
}
