package bitbucket

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Onboarding's endpoints: webhooks and permissions, which need admin rights
// on the target, so they run on a team admin's own token (WithToken), plus
// the reachability proof the team's bot runs on its own.

// WithToken is a copy of the client that sends token instead of the team
// account's: a team admin's own token, for one onboarding request and then
// dropped. The transport (and its pool) is shared; the token is never logged.
func (c *Client) WithToken(token string) *Client {
	clone := *c
	clone.token = token
	return &clone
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
