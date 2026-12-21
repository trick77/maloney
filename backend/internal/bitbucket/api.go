package bitbucket

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	pathpkg "path"
	"strconv"
	"strings"
)

// pageLimit is the page size for every paged collection.
const pageLimit = 100

// Shapes below are from the DC REST docs, unverified against a 10.x
// instance: the archived=ALL filter and the archived field, a branch's
// startPoint as a bare commit SHA, a browse PUT without sourceCommitId
// adding a file, and the default-reviewers plugin's path, query and
// plain-array answer. The tests pin these.

// Paths handed to do and url are escaped already: every key, slug and file
// path segment goes through seg, so a `/` or `?` in one stays inside its
// segment. `.` and `..` survive escaping; the callers' validation keeps them
// out (config.ValidProjectKey, config.ValidRepoSlug).

// seg escapes one path segment.
func seg(s string) string { return url.PathEscape(s) }

// segs escapes a slash-separated path segment by segment, slashes kept.
func segs(p string) string {
	parts := strings.Split(p, "/")
	for i, s := range parts {
		parts[i] = seg(s)
	}
	return strings.Join(parts, "/")
}

// prPath is the base path of one pull request.
func prPath(project, repo string, prID int) string {
	return fmt.Sprintf("%s/pull-requests/%d", targetPath(project, repo), prID)
}

// targetPath addresses a project (repo == "") or one repo inside it.
func targetPath(project, repo string) string {
	base := apiBase + "/projects/" + seg(project)
	if repo == "" {
		return base
	}
	return base + "/repos/" + seg(repo)
}

func shortSHA(s string) string {
	if len(s) > 10 {
		return s[:10]
	}
	return s
}

// pageOf is one page of a paged collection of V.
type pageOf[V any] struct {
	Values        []V   `json:"values"`
	IsLastPage    *bool `json:"isLastPage"`
	NextPageStart *int  `json:"nextPageStart"`
}

// walkPages walks a collection page by page until done returns true,
// fetching no page past that one; filter adds its own query parameters to
// every page's request. It stops on isLastPage (a response without the field
// counts as the last), and also when nextPageStart fails to advance, so a
// server echoing an offset cannot spin this forever.
func walkPages[V any](ctx context.Context, c *Client, path string, filter url.Values, done func(pageOf[V]) bool) error {
	start := 0
	for {
		var p pageOf[V]
		query := url.Values{"start": {strconv.Itoa(start)}, "limit": {strconv.Itoa(pageLimit)}}
		for k, v := range filter {
			query[k] = v
		}
		if err := c.do(ctx, http.MethodGet, path, query, nil, &p); err != nil {
			return err
		}
		if done(p) {
			return nil
		}
		if p.IsLastPage == nil || *p.IsLastPage {
			return nil
		}
		if p.NextPageStart == nil || *p.NextPageStart <= start {
			return nil
		}
		start = *p.NextPageStart
	}
}

// --- repositories and branches ----------------------------------------------

// Repo is a repository as the project listing and the repo endpoint return it.
type Repo struct {
	ID       int
	Slug     string
	Project  string
	Archived bool
	// CloneURL is the repository for git over HTTP(S), as Bitbucket names it
	// (never one built here: a context path or a proxy rewrites it), without
	// the userinfo Bitbucket puts in: auth goes in a header. Empty when the
	// links name no HTTP clone URL.
	CloneURL string
}

// repoJSON is Repo on the wire.
type repoJSON struct {
	ID      int    `json:"id"`
	Slug    string `json:"slug"`
	Project struct {
		Key string `json:"key"`
	} `json:"project"`
	Archived bool `json:"archived"`
	Links    struct {
		Clone []struct {
			Href string `json:"href"`
			Name string `json:"name"`
		} `json:"clone"`
	} `json:"links"`
}

func (r repoJSON) repo() Repo {
	return Repo{ID: r.ID, Slug: r.Slug, Project: r.Project.Key, Archived: r.Archived, CloneURL: r.httpClone()}
}

// httpClone is the first http/https clone link with its userinfo removed,
// "" for none.
func (r repoJSON) httpClone() string {
	for _, l := range r.Links.Clone {
		if l.Name != "http" && l.Name != "https" {
			continue
		}
		u, err := url.Parse(l.Href)
		if err != nil {
			continue
		}
		u.User = nil
		return u.String()
	}
	return ""
}

// ErrNoHTTPClone is a repository whose links name no HTTP clone URL.
var ErrNoHTTPClone = errors.New("no HTTP clone URL")

// ListProjectRepos is every repository in the project, archived ones
// included and flagged.
func (c *Client) ListProjectRepos(ctx context.Context, project string) ([]Repo, error) {
	var out []Repo
	err := walkPages(ctx, c, targetPath(project, "")+"/repos", url.Values{"archived": {"ALL"}}, func(p pageOf[repoJSON]) bool {
		for _, r := range p.Values {
			out = append(out, r.repo())
		}
		return false
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RepoInfo reads one repository.
func (c *Client) RepoInfo(ctx context.Context, project, repo string) (Repo, error) {
	var r repoJSON
	if err := c.do(ctx, http.MethodGet, targetPath(project, repo), nil, nil, &r); err != nil {
		return Repo{}, err
	}
	return r.repo(), nil
}

// CloneURL is the repository's HTTP(S) clone URL (Repo.CloneURL), or
// ErrNoHTTPClone when Bitbucket names none.
func (c *Client) CloneURL(ctx context.Context, project, repo string) (string, error) {
	r, err := c.RepoInfo(ctx, project, repo)
	if err != nil {
		return "", err
	}
	if r.CloneURL == "" {
		return "", fmt.Errorf("%s/%s: %w", project, repo, ErrNoHTTPClone)
	}
	return r.CloneURL, nil
}

// DefaultBranch is the repo's configured default branch as a ref id
// (refs/heads/main), set even before the branch exists.
func (c *Client) DefaultBranch(ctx context.Context, project, repo string) (string, error) {
	var ref struct {
		ID string `json:"id"`
	}
	if err := c.do(ctx, http.MethodGet, targetPath(project, repo)+"/default-branch", nil, nil, &ref); err != nil {
		return "", err
	}
	if ref.ID == "" {
		return "", fmt.Errorf("%s/%s: default branch without an id", project, repo)
	}
	return ref.ID, nil
}

// BranchHead is the commit branch points at. filterText is a substring
// match, so only a branch whose displayId equals branch counts; none is
// found=false with a nil error.
func (c *Client) BranchHead(ctx context.Context, project, repo, branch string) (commit string, found bool, err error) {
	type ref struct {
		DisplayID    string `json:"displayId"`
		LatestCommit string `json:"latestCommit"`
	}
	err = walkPages(ctx, c, targetPath(project, repo)+"/branches", url.Values{"filterText": {branch}}, func(p pageOf[ref]) bool {
		for _, r := range p.Values {
			if r.DisplayID == branch {
				commit, found = r.LatestCommit, true
				return true
			}
		}
		return false
	})
	if err != nil {
		return "", false, err
	}
	return commit, found, nil
}

// ChangedPaths are the paths changed between commits a and b, each once, a
// moved or copied file's source path included. The compare endpoint is asked
// both ways (from a to b, and from b to a) and the answers are united: which
// side it measures from, and whether it diffs from the merge base (where one
// direction lists nothing), is unverified against a 10.x instance, and a
// change missed would read as no change.
func (c *Client) ChangedPaths(ctx context.Context, project, repo, a, b string) ([]string, error) {
	type pathJSON struct {
		ToString string `json:"toString"`
	}
	type change struct {
		Path    pathJSON  `json:"path"`
		SrcPath *pathJSON `json:"srcPath"`
	}
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	path := targetPath(project, repo) + "/compare/changes"
	for _, dir := range [][2]string{{a, b}, {b, a}} {
		unnamed := false
		err := walkPages(ctx, c, path, url.Values{"from": {dir[0]}, "to": {dir[1]}}, func(p pageOf[change]) bool {
			for _, ch := range p.Values {
				if ch.Path.ToString == "" || (ch.SrcPath != nil && ch.SrcPath.ToString == "") {
					unnamed = true
					return true
				}
				add(ch.Path.ToString)
				if ch.SrcPath != nil {
					add(ch.SrcPath.ToString)
				}
			}
			return false
		})
		if err != nil {
			return nil, err
		}
		if unnamed {
			// A change whose path cannot be read is no proof of no change.
			return nil, fmt.Errorf("compare %s/%s: a change without a path", project, repo)
		}
	}
	return out, nil
}

// CreateBranch creates branch name at startPoint, a commit SHA.
func (c *Client) CreateBranch(ctx context.Context, project, repo, name, startPoint string) error {
	body := map[string]any{"name": name, "startPoint": startPoint}
	if err := c.do(ctx, http.MethodPost, targetPath(project, repo)+"/branches", nil, body, nil); err != nil {
		return err
	}
	c.log.InfoContext(ctx, "branch_created", "project", project, "repo", repo, "branch", name, "at", shortSHA(startPoint))
	return nil
}

// DeleteBranch deletes branch name (branch-utils, not the core API).
func (c *Client) DeleteBranch(ctx context.Context, project, repo, name string) error {
	path := "/rest/branch-utils/1.0/projects/" + seg(project) + "/repos/" + seg(repo) + "/branches"
	body := map[string]any{"name": "refs/heads/" + name, "dryRun": false}
	if err := c.do(ctx, http.MethodDelete, path, nil, body, nil); err != nil {
		return err
	}
	c.log.InfoContext(ctx, "branch_deleted", "project", project, "repo", repo, "branch", name)
	return nil
}

// EditFile commits content as the whole new body of path on branch, the
// way Bitbucket's "Edit file" does, and returns the new commit's id.
// sourceCommitID is the commit content was derived from: Bitbucket refuses
// with 409 when the branch has moved past it, so nothing written meanwhile
// is overwritten. "" sends no sourceCommitId at all, which is how a new
// file is added. 401/403 is a token or account without write permission on
// that branch.
//
// The body is multipart, never JSON: the endpoint takes form fields only.
// content goes out byte for byte.
func (c *Client) EditFile(ctx context.Context, project, repo, branch, path, sourceCommitID, message string, content []byte) (string, error) {
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	fields := [][2]string{{"branch", branch}, {"message", message}}
	if sourceCommitID != "" {
		fields = append(fields, [2]string{"sourceCommitId", sourceCommitID})
	}
	for _, f := range fields {
		if err := form.WriteField(f[0], f[1]); err != nil {
			return "", err
		}
	}
	part, err := form.CreateFormFile("content", pathpkg.Base(path))
	if err != nil {
		return "", err
	}
	if _, err := part.Write(content); err != nil {
		return "", err
	}
	if err := form.Close(); err != nil {
		return "", err
	}
	apiPath := targetPath(project, repo) + "/browse/" + segs(path)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.url(apiPath, nil), &body)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", form.FormDataContentType())
	// Bitbucket's XSRF check refuses a multipart write without it.
	req.Header.Set("X-Atlassian-Token", "no-check")
	resp, err := c.send(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", statusError(http.MethodPut, apiPath, resp)
	}
	var commit struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&commit); err != nil {
		return "", fmt.Errorf("decode PUT %s: %w", apiPath, err)
	}
	if commit.ID == "" {
		return "", fmt.Errorf("PUT %s: no commit id in the answer", apiPath)
	}
	c.log.InfoContext(ctx, "file_committed", "project", project, "repo", repo, "branch", branch, "path", path,
		"commit", shortSHA(commit.ID))
	return commit.ID, nil
}

// --- pull requests ------------------------------------------------------------

// DefaultReviewers is the user names the repo's default-reviewer conditions
// add to a PR from fromBranch to toBranch within the repo (repoID on both
// sides). Inactive users are left out: Bitbucket refuses them as reviewers.
func (c *Client) DefaultReviewers(ctx context.Context, project, repo string, repoID int, fromBranch, toBranch string) ([]string, error) {
	path := "/rest/default-reviewers/1.0/projects/" + seg(project) + "/repos/" + seg(repo) + "/reviewers"
	id := strconv.Itoa(repoID)
	query := url.Values{
		"sourceRepoId": {id},
		"targetRepoId": {id},
		"sourceRefId":  {"refs/heads/" + fromBranch},
		"targetRefId":  {"refs/heads/" + toBranch},
	}
	var users []struct {
		Name   string `json:"name"`
		Active *bool  `json:"active"`
	}
	if err := c.do(ctx, http.MethodGet, path, query, nil, &users); err != nil {
		return nil, err
	}
	var out []string
	for _, u := range users {
		if u.Name == "" || (u.Active != nil && !*u.Active) {
			continue
		}
		out = append(out, u.Name)
	}
	return out, nil
}

// NewPR is a pull request to open between two branches of one repository.
// Branches are bare names, not ref ids.
type NewPR struct {
	Title, Description, FromBranch, ToBranch string
	// Reviewers are user names; none sends no reviewers key.
	Reviewers []string
}

// CreatePR opens pr and returns its id.
func (c *Client) CreatePR(ctx context.Context, project, repo string, pr NewPR) (int, error) {
	type repoRef struct {
		Slug    string `json:"slug"`
		Project struct {
			Key string `json:"key"`
		} `json:"project"`
	}
	type ref struct {
		ID         string  `json:"id"`
		Repository repoRef `json:"repository"`
	}
	type reviewer struct {
		User struct {
			Name string `json:"name"`
		} `json:"user"`
	}
	var target repoRef
	target.Slug = repo
	target.Project.Key = project
	body := struct {
		Title       string     `json:"title"`
		Description string     `json:"description"`
		FromRef     ref        `json:"fromRef"`
		ToRef       ref        `json:"toRef"`
		Reviewers   []reviewer `json:"reviewers,omitempty"`
	}{
		Title:       pr.Title,
		Description: pr.Description,
		FromRef:     ref{ID: "refs/heads/" + pr.FromBranch, Repository: target},
		ToRef:       ref{ID: "refs/heads/" + pr.ToBranch, Repository: target},
	}
	for _, name := range pr.Reviewers {
		var r reviewer
		r.User.Name = name
		body.Reviewers = append(body.Reviewers, r)
	}
	var created struct {
		ID int `json:"id"`
	}
	if err := c.do(ctx, http.MethodPost, targetPath(project, repo)+"/pull-requests", nil, body, &created); err != nil {
		return 0, err
	}
	if created.ID == 0 {
		return 0, fmt.Errorf("POST %s/pull-requests: no PR id in the answer", targetPath(project, repo))
	}
	c.log.InfoContext(ctx, "pr_opened", "project", project, "repo", repo, "pr", created.ID, "branch", pr.FromBranch)
	return created.ID, nil
}

// PRState is the PR's state: OPEN, DECLINED or MERGED.
func (c *Client) PRState(ctx context.Context, project, repo string, prID int) (string, error) {
	var pr struct {
		State string `json:"state"`
	}
	if err := c.do(ctx, http.MethodGet, prPath(project, repo, prID), nil, nil, &pr); err != nil {
		return "", err
	}
	return pr.State, nil
}

// PRByBranch is the newest PR, in any state, whose source is branch in this
// repo; none is found=false with a nil error.
func (c *Client) PRByBranch(ctx context.Context, project, repo, branch string) (prID int, state string, found bool, err error) {
	query := url.Values{
		"at":        {"refs/heads/" + branch},
		"direction": {"OUTGOING"},
		"state":     {"ALL"},
		"limit":     {"1"},
	}
	var p pageOf[struct {
		ID    int    `json:"id"`
		State string `json:"state"`
	}]
	if err := c.do(ctx, http.MethodGet, targetPath(project, repo)+"/pull-requests", query, nil, &p); err != nil {
		return 0, "", false, err
	}
	if len(p.Values) == 0 {
		return 0, "", false, nil
	}
	return p.Values[0].ID, p.Values[0].State, true, nil
}

// --- comments -------------------------------------------------------------------

// Comment is one PR comment as Bitbucket returns it.
type Comment struct {
	ID      int    `json:"id"`
	Version int    `json:"version"`
	Text    string `json:"text"`
	Author  struct {
		Name        string `json:"name"`
		DisplayName string `json:"displayName"`
	} `json:"author"`
	// ThreadResolved is set on a thread's root once someone resolved it.
	ThreadResolved bool `json:"threadResolved"`
}

// PostPRComment posts a top-level comment and returns its id and version. The
// version is needed to edit it later; Bitbucket omits it on a fresh comment,
// which means 0.
func (c *Client) PostPRComment(ctx context.Context, project, repo string, prID int, text string) (id, version int, err error) {
	var created struct {
		ID      int `json:"id"`
		Version int `json:"version"`
	}
	if err := c.do(ctx, http.MethodPost, prPath(project, repo, prID)+"/comments", nil,
		map[string]any{"text": text}, &created); err != nil {
		return 0, 0, err
	}
	c.log.InfoContext(ctx, "comment_posted", "project", project, "repo", repo, "pr", prID, "comment", created.ID)
	return created.ID, created.Version, nil
}

// ReplyToComment answers one comment in its thread and returns the new
// comment's id, so a later reply under it can be told apart from any other.
// A resolved thread refuses the reply (ThreadResolved).
func (c *Client) ReplyToComment(ctx context.Context, project, repo string, prID, parentCommentID int, text string) (int, error) {
	var created struct {
		ID int `json:"id"`
	}
	payload := map[string]any{"text": text, "parent": map[string]any{"id": parentCommentID}}
	if err := c.do(ctx, http.MethodPost, prPath(project, repo, prID)+"/comments", nil, payload, &created); err != nil {
		return 0, err
	}
	c.log.InfoContext(ctx, "comment_replied", "project", project, "repo", repo, "pr", prID,
		"parent", parentCommentID, "comment", created.ID)
	return created.ID, nil
}

// FetchPRComment reads one comment, for its current text and version.
func (c *Client) FetchPRComment(ctx context.Context, project, repo string, prID, commentID int) (*Comment, error) {
	var out Comment
	path := fmt.Sprintf("%s/comments/%d", prPath(project, repo, prID), commentID)
	if err := c.do(ctx, http.MethodGet, path, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
