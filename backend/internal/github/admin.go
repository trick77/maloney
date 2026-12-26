package github

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/trick77/maloney/internal/forge"
)

// hookEvents are the events a team's webhook delivers, sorted.
var hookEvents = []string{eventPullRequest, eventReviewComment}

// hooksPath is the repo's webhook collection. GitHub has none for a user
// account, so a whole project is forge.ErrUnsupported.
func hooksPath(project, repo string) (string, error) {
	if repo == "" {
		return "", fmt.Errorf("webhooks of the whole of %s: %w", project, forge.ErrUnsupported)
	}
	return repoPath(project, repo) + "/hooks", nil
}

func hookBody(spec forge.HookSpec) map[string]any {
	return map[string]any{
		"name":   "web", // the only name GitHub takes
		"active": true,
		"events": hookEvents,
		"config": map[string]any{
			"url":          spec.URL,
			"content_type": "json",
			"secret":       spec.Secret,
			"insecure_ssl": "0",
		},
	}
}

// Hooks are the repo's webhooks. GitHub masks their secrets. To a token
// without admin on a repo it can read GitHub answers 404, as for a repo that
// is gone: told apart here, the former is a 403 StatusError.
func (c *Client) Hooks(ctx context.Context, project, repo string) ([]forge.Hook, error) {
	path, err := hooksPath(project, repo)
	if err != nil {
		return nil, err
	}
	var out []forge.Hook
	err = walkPages(ctx, c, path, func(hooks []map[string]any) bool {
		for _, h := range hooks {
			id, _ := h["id"].(float64)
			u, _ := hookConfig(h)["url"].(string)
			out = append(out, forge.Hook{ID: int(id), URL: u, Raw: h})
		}
		return false
	})
	if forge.Status(err) == http.StatusNotFound &&
		c.do(ctx, http.MethodGet, repoPath(project, repo), nil, nil, nil) == nil {
		return nil, &forge.StatusError{Method: http.MethodGet, Path: path, Status: http.StatusForbidden,
			Body: "the token has no admin rights on the repository"}
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

func hookConfig(raw map[string]any) map[string]any {
	conf, _ := raw["config"].(map[string]any)
	return conf
}

// CreateHook registers the team's webhook on the repo and returns its id.
func (c *Client) CreateHook(ctx context.Context, project, repo string, spec forge.HookSpec) (int, error) {
	path, err := hooksPath(project, repo)
	if err != nil {
		return 0, err
	}
	var created struct {
		ID int `json:"id"`
	}
	if err := c.do(ctx, http.MethodPost, path, nil, hookBody(spec), &created); err != nil {
		return 0, err
	}
	if created.ID == 0 {
		return 0, fmt.Errorf("POST %s: no webhook id in the answer", path)
	}
	return created.ID, nil
}

// UpdateHook makes hook id match spec.
func (c *Client) UpdateHook(ctx context.Context, project, repo string, id int, spec forge.HookSpec) error {
	path, err := hooksPath(project, repo)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPatch, fmt.Sprintf("%s/%d", path, id), nil, hookBody(spec), nil)
}

// DeleteHook removes hook id.
func (c *Client) DeleteHook(ctx context.Context, project, repo string, id int) error {
	path, err := hooksPath(project, repo)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodDelete, fmt.Sprintf("%s/%d", path, id), nil, nil, nil)
}

// HookDrift lists what h would have to change to match spec. The order is
// fixed and part of the user-facing text; empty means up to date. GitHub
// masks a stored secret, so only its absence is visible.
func (c *Client) HookDrift(h forge.Hook, spec forge.HookSpec) []string {
	drift := []string{}
	conf := hookConfig(h.Raw)
	// word is a setting as text, or what GitHub takes it for when absent.
	word := func(key, absent string) string {
		if v := conf[key]; v != nil && v != "" {
			return fmt.Sprint(v)
		}
		return absent
	}
	if h.URL != spec.URL {
		was := "None"
		if h.URL != "" {
			was = quoted(h.URL)
		}
		drift = append(drift, fmt.Sprintf("url: %s -> %s", was, quoted(spec.URL)))
	}

	var has, missing, extra []string
	list, _ := h.Raw["events"].([]any)
	for _, e := range list {
		if s, ok := e.(string); ok {
			has = append(has, s)
		}
	}
	for _, e := range hookEvents {
		if !slices.Contains(has, e) {
			missing = append(missing, e)
		}
	}
	for _, e := range has {
		if !slices.Contains(hookEvents, e) {
			extra = append(extra, e)
		}
	}
	if len(missing) > 0 || len(extra) > 0 {
		slices.Sort(extra)
		drift = append(drift, fmt.Sprintf("events: missing=%s extra=%s", quotedList(missing), quotedList(extra)))
	}

	if v, present := h.Raw["active"]; present && v != true {
		drift = append(drift, "active: False -> True")
	}
	if v := word("content_type", "form"); v != "json" {
		drift = append(drift, fmt.Sprintf("content_type: %s -> json", v))
	}
	if v := word("insecure_ssl", "0"); v != "0" {
		drift = append(drift, fmt.Sprintf("insecure_ssl: %s -> 0", v))
	}
	if word("secret", "") == "" {
		drift = append(drift, "secret: (unset) -> (set)")
	}
	return drift
}

// quoted and quotedList render drift values the way the Bitbucket onboarding
// does: 'a', ['a', 'b'].
func quoted(s string) string {
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		return `"` + s + `"`
	}
	return "'" + strings.ReplaceAll(s, "'", `\'`) + "'"
}

func quotedList(items []string) string {
	parts := make([]string, len(items))
	for i, s := range items {
		parts[i] = quoted(s)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// collaboratorPath is username as a collaborator of the repo; a whole project
// has none.
func collaboratorPath(project, repo, username string) (string, error) {
	if repo == "" {
		return "", fmt.Errorf("access to the whole of %s: %w", project, forge.ErrUnsupported)
	}
	return repoPath(project, repo) + "/collaborators/" + seg(username), nil
}

// Access is username's effective permission on the repo. A user GitHub does
// not know has none. An invitation not accepted yet does not count.
func (c *Client) Access(ctx context.Context, project, repo, username string) (forge.Access, error) {
	path, err := collaboratorPath(project, repo, username)
	if err != nil {
		return forge.Access{}, err
	}
	var got struct {
		Permission string `json:"permission"`
	}
	err = c.do(ctx, http.MethodGet, path+"/permission", nil, nil, &got)
	switch {
	case forge.Status(err) == http.StatusNotFound:
		return forge.Access{}, nil
	case err != nil:
		return forge.Access{}, err
	case got.Permission == "none":
		return forge.Access{}, nil
	}
	canWrite := slices.Contains([]string{"admin", "maintain", "write"}, got.Permission)
	return forge.Access{CanWrite: canWrite, Label: got.Permission}, nil
}

// GrantWrite makes username a collaborator who can write. Someone new to the
// repo is only invited: AcceptAccess on their token completes it.
func (c *Client) GrantWrite(ctx context.Context, project, repo, username string) (string, error) {
	path, err := collaboratorPath(project, repo, username)
	if err != nil {
		return "", err
	}
	if err := c.do(ctx, http.MethodPut, path, nil, map[string]any{"permission": "push"}, nil); err != nil {
		return "", err
	}
	return "write", nil
}
