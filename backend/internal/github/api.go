package github

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/trick77/maloney/internal/forge"
)

// compareFileCap is the files GitHub names in one comparison at most; the
// rest is dropped without a word.
const compareFileCap = 300

func repoPath(project, repo string) string { return "/repos/" + seg(project) + "/" + seg(repo) }

func pullPath(project, repo string, prID int) string {
	return fmt.Sprintf("%s/pulls/%d", repoPath(project, repo), prID)
}

func shortSHA(s string) string {
	if len(s) > 10 {
		return s[:10]
	}
	return s
}

// --- repositories and branches ----------------------------------------------

type repoJSON struct {
	ID    int    `json:"id"`
	Name  string `json:"name"`
	Owner struct {
		Login string `json:"login"`
	} `json:"owner"`
	Archived      bool   `json:"archived"`
	CloneURL      string `json:"clone_url"`
	DefaultBranch string `json:"default_branch"`
}

func (c *Client) getRepo(ctx context.Context, project, repo string) (repoJSON, error) {
	var r repoJSON
	err := c.do(ctx, http.MethodGet, repoPath(project, repo), nil, nil, &r)
	return r, err
}

// ListProjectRepos is forge.ErrUnsupported: a team on GitHub names its
// repositories one by one.
func (c *Client) ListProjectRepos(_ context.Context, project string) ([]forge.Repo, error) {
	return nil, fmt.Errorf("list the repositories of %s: %w", project, forge.ErrUnsupported)
}

// GetProject proves the owner exists and the token is good.
func (c *Client) GetProject(ctx context.Context, project string) error {
	return c.do(ctx, http.MethodGet, "/users/"+seg(project), nil, nil, nil)
}

// RepoInfo reads one repository.
func (c *Client) RepoInfo(ctx context.Context, project, repo string) (forge.Repo, error) {
	r, err := c.getRepo(ctx, project, repo)
	if err != nil {
		return forge.Repo{}, err
	}
	return forge.Repo{ID: r.ID, Slug: r.Name, Project: r.Owner.Login, Archived: r.Archived, CloneURL: r.CloneURL}, nil
}

// DefaultBranch is the repo's default branch as a ref id (refs/heads/main).
func (c *Client) DefaultBranch(ctx context.Context, project, repo string) (string, error) {
	r, err := c.getRepo(ctx, project, repo)
	if err != nil {
		return "", err
	}
	if r.DefaultBranch == "" {
		return "", fmt.Errorf("%s/%s: no default branch in the answer", project, repo)
	}
	return "refs/heads/" + r.DefaultBranch, nil
}

// BranchHead is the commit branch points at; no such branch is found=false
// with a nil error, and so is any branch of an empty repository, which GitHub
// answers with a 409.
func (c *Client) BranchHead(ctx context.Context, project, repo, branch string) (commit string, found bool, err error) {
	var ref struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	path := repoPath(project, repo) + "/git/ref/heads/" + segs(branch)
	err = c.do(ctx, http.MethodGet, path, nil, nil, &ref)
	err = remap(err, http.StatusConflict, "Git Repository is empty", http.StatusNotFound)
	switch {
	case forge.Status(err) == http.StatusNotFound:
		return "", false, nil
	case err != nil:
		return "", false, err
	case ref.Object.SHA == "":
		return "", false, fmt.Errorf("GET %s: no commit in the answer", path)
	}
	return ref.Object.SHA, true, nil
}

// comparison is what changed in one commit since its merge base with another.
type comparison struct {
	Status string `json:"status"`
	Files  []struct {
		Filename         string `json:"filename"`
		PreviousFilename string `json:"previous_filename"`
		Status           string `json:"status"`
	} `json:"files"`
}

func (c *Client) compare(ctx context.Context, project, repo, base, head string) (comparison, error) {
	var cmp comparison
	path := repoPath(project, repo) + "/compare/" + seg(base) + "..." + seg(head)
	if err := c.do(ctx, http.MethodGet, path, nil, nil, &cmp); err != nil {
		return comparison{}, err
	}
	if len(cmp.Files) >= compareFileCap {
		return comparison{}, fmt.Errorf("GET %s: %d changed files, the list is cut at %d", path, len(cmp.Files), compareFileCap)
	}
	for _, f := range cmp.Files {
		if f.Filename == "" || (f.Status == "renamed" && f.PreviousFilename == "") {
			// A change whose path cannot be read is no proof of no change.
			return comparison{}, fmt.Errorf("GET %s: a change without a path", path)
		}
	}
	return cmp, nil
}

// ChangedPaths are the paths changed between commits a and b, each once, a
// renamed or copied file's source path included. GitHub compares from the
// merge base, so nothing is listed towards an ancestor: then the other
// direction is asked. For commits on two lines of history, or a status not
// known here, both are united. A list GitHub cut is an error.
func (c *Client) ChangedPaths(ctx context.Context, project, repo, a, b string) ([]string, error) {
	forth, err := c.compare(ctx, project, repo, a, b)
	if err != nil {
		return nil, err
	}
	all := []comparison{forth}
	switch forth.Status {
	case "ahead", "identical":
	default:
		back, err := c.compare(ctx, project, repo, b, a)
		if err != nil {
			return nil, err
		}
		if forth.Status == "behind" {
			all = nil
		}
		all = append(all, back)
	}
	var out []string
	seen := map[string]bool{"": true}
	for _, cmp := range all {
		for _, f := range cmp.Files {
			for _, p := range []string{f.Filename, f.PreviousFilename} {
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
		}
	}
	return out, nil
}

// CreateBranch creates branch name at startPoint, a commit SHA. A branch that
// exists already is a 409 StatusError (GitHub: 422).
func (c *Client) CreateBranch(ctx context.Context, project, repo, name, startPoint string) error {
	body := map[string]any{"ref": "refs/heads/" + name, "sha": startPoint}
	if err := c.do(ctx, http.MethodPost, repoPath(project, repo)+"/git/refs", nil, body, nil); err != nil {
		return remap(err, http.StatusUnprocessableEntity, "Reference already exists", http.StatusConflict)
	}
	c.log.InfoContext(ctx, "branch_created", "project", project, "repo", repo, "branch", name, "at", shortSHA(startPoint))
	return nil
}

// DeleteBranch deletes branch name. A branch that does not exist is a 404
// StatusError (GitHub: 422).
func (c *Client) DeleteBranch(ctx context.Context, project, repo, name string) error {
	path := repoPath(project, repo) + "/git/refs/heads/" + segs(name)
	if err := c.do(ctx, http.MethodDelete, path, nil, nil, nil); err != nil {
		return remap(err, http.StatusUnprocessableEntity, "Reference does not exist", http.StatusNotFound)
	}
	c.log.InfoContext(ctx, "branch_deleted", "project", project, "repo", repo, "branch", name)
	return nil
}

// EditFile commits content as the whole new body of path on branch and
// returns the new commit's id. GitHub knows no source commit: the file's
// blob on the branch is read first and named as the one replaced, so only a
// change between that read and the commit is refused (409), not one since
// sourceCommitID.
func (c *Client) EditFile(ctx context.Context, project, repo, branch, path, _, message string, content []byte) (string, error) {
	apiPath := repoPath(project, repo) + "/contents/" + segs(path)
	var old struct {
		SHA string `json:"sha"`
	}
	err := c.do(ctx, http.MethodGet, apiPath, url.Values{"ref": {branch}}, nil, &old)
	if err != nil && forge.Status(err) != http.StatusNotFound {
		return "", err
	}
	body := map[string]any{
		"message": message,
		"content": base64.StdEncoding.EncodeToString(content),
		"branch":  branch,
	}
	if old.SHA != "" {
		body["sha"] = old.SHA
	}
	var done struct {
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	if err := c.do(ctx, http.MethodPut, apiPath, nil, body, &done); err != nil {
		return "", err
	}
	if done.Commit.SHA == "" {
		return "", fmt.Errorf("PUT %s: no commit id in the answer", apiPath)
	}
	c.log.InfoContext(ctx, "file_committed", "project", project, "repo", repo, "branch", branch, "path", path,
		"commit", shortSHA(done.Commit.SHA))
	return done.Commit.SHA, nil
}

// --- pull requests ------------------------------------------------------------

// DefaultReviewers is always empty: GitHub asks the CODEOWNERS by itself.
func (c *Client) DefaultReviewers(context.Context, string, string, int, string, string) ([]string, error) {
	return nil, nil
}

// CreatePR opens pr and returns its number. pr.Reviewers is ignored
// (DefaultReviewers names none).
func (c *Client) CreatePR(ctx context.Context, project, repo string, pr forge.NewPR) (int, error) {
	path := repoPath(project, repo) + "/pulls"
	body := map[string]any{"title": pr.Title, "body": pr.Description, "head": pr.FromBranch, "base": pr.ToBranch}
	var created struct {
		Number int `json:"number"`
	}
	if err := c.do(ctx, http.MethodPost, path, nil, body, &created); err != nil {
		return 0, err
	}
	if created.Number == 0 {
		return 0, fmt.Errorf("POST %s: no PR number in the answer", path)
	}
	c.log.InfoContext(ctx, "pr_opened", "project", project, "repo", repo, "pr", created.Number, "branch", pr.FromBranch)
	return created.Number, nil
}

type pullJSON struct {
	State  string `json:"state"`
	Merged bool   `json:"merged"`
	Head   struct {
		SHA string `json:"sha"`
	} `json:"head"`
}

func (c *Client) getPull(ctx context.Context, project, repo string, prID int) (pullJSON, error) {
	var pr pullJSON
	err := c.do(ctx, http.MethodGet, pullPath(project, repo, prID), nil, nil, &pr)
	return pr, err
}

// PRState is the PR's state: forge.PROpen, PRMerged or PRDeclined.
func (c *Client) PRState(ctx context.Context, project, repo string, prID int) (string, error) {
	pr, err := c.getPull(ctx, project, repo, prID)
	switch {
	case err != nil:
		return "", err
	case pr.State == "open":
		return forge.PROpen, nil
	case pr.State == "closed":
		return closedState(pr.Merged), nil
	}
	return "", fmt.Errorf("GET %s: unknown state %q", pullPath(project, repo, prID), pr.State)
}

func closedState(merged bool) string {
	if merged {
		return forge.PRMerged
	}
	return forge.PRDeclined
}

// PRByBranch is the newest PR, in any state, whose source is branch in this
// repo; none is found=false with a nil error. Its state is asked for on its
// own: the list does not say whether a closed PR was merged.
func (c *Client) PRByBranch(ctx context.Context, project, repo, branch string) (prID int, state string, found bool, err error) {
	query := url.Values{
		"head":      {project + ":" + branch},
		"state":     {"all"},
		"sort":      {"created"},
		"direction": {"desc"},
		"per_page":  {"1"},
	}
	var prs []struct {
		Number int `json:"number"`
	}
	if err := c.do(ctx, http.MethodGet, repoPath(project, repo)+"/pulls", query, nil, &prs); err != nil {
		return 0, "", false, err
	}
	if len(prs) == 0 {
		return 0, "", false, nil
	}
	prID = prs[0].Number
	if state, err = c.PRState(ctx, project, repo, prID); err != nil {
		return 0, "", false, err
	}
	return prID, state, true, nil
}

// --- comments -------------------------------------------------------------------

// markerFile is the PR's changed file under forge.MarkerDir.
func (c *Client) markerFile(ctx context.Context, project, repo string, prID int) (string, error) {
	type file struct {
		Filename string `json:"filename"`
		Status   string `json:"status"`
	}
	marker := ""
	err := walkPages(ctx, c, pullPath(project, repo, prID)+"/files", func(files []file) bool {
		for _, f := range files {
			// A removed file has no line on the new side to comment on.
			if strings.HasPrefix(f.Filename, forge.MarkerDir) && f.Status != "removed" {
				marker = f.Filename
				return true
			}
		}
		return false
	})
	if err != nil {
		return "", err
	}
	if marker == "" {
		return "", fmt.Errorf("%s/%s: PR #%d changes no file under %s to comment on", project, repo, prID, forge.MarkerDir)
	}
	return marker, nil
}

// PostPRComment starts a review thread on line 1 of the PR's marker file: a
// PR's plain comments take no replies on GitHub. The version is always 0.
func (c *Client) PostPRComment(ctx context.Context, project, repo string, prID int, text string) (id, version int, err error) {
	pr, err := c.getPull(ctx, project, repo, prID)
	if err != nil {
		return 0, 0, err
	}
	marker, err := c.markerFile(ctx, project, repo, prID)
	if err != nil {
		return 0, 0, err
	}
	id, err = c.postComment(ctx, project, repo, prID, map[string]any{
		"body": text, "commit_id": pr.Head.SHA, "path": marker, "line": 1, "side": "RIGHT",
	})
	if err != nil {
		return 0, 0, err
	}
	c.log.InfoContext(ctx, "comment_posted", "project", project, "repo", repo, "pr", prID, "comment", id)
	return id, 0, nil
}

// ReplyToComment answers one review comment in its thread and returns the new
// comment's id. A resolved thread takes the reply too, so this is never
// forge.ErrThreadResolved.
func (c *Client) ReplyToComment(ctx context.Context, project, repo string, prID, parentCommentID int, text string) (int, error) {
	id, err := c.postComment(ctx, project, repo, prID, map[string]any{"body": text, "in_reply_to": parentCommentID})
	if err != nil {
		return 0, err
	}
	c.log.InfoContext(ctx, "comment_replied", "project", project, "repo", repo, "pr", prID,
		"parent", parentCommentID, "comment", id)
	return id, nil
}

func (c *Client) postComment(ctx context.Context, project, repo string, prID int, body map[string]any) (int, error) {
	path := pullPath(project, repo, prID) + "/comments"
	var created struct {
		ID int `json:"id"`
	}
	if err := c.do(ctx, http.MethodPost, path, nil, body, &created); err != nil {
		return 0, err
	}
	if created.ID == 0 {
		return 0, fmt.Errorf("POST %s: no comment id in the answer", path)
	}
	return created.ID, nil
}

// --- access ---------------------------------------------------------------------

// AcceptAccess accepts the account's pending invitation to the repo; none
// pending is no error.
func (c *Client) AcceptAccess(ctx context.Context, project, repo string) error {
	const path = "/user/repository_invitations"
	type invitation struct {
		ID         int `json:"id"`
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
	}
	id := 0
	err := walkPages(ctx, c, path, func(invitations []invitation) bool {
		for _, in := range invitations {
			if strings.EqualFold(in.Repository.FullName, project+"/"+repo) {
				id = in.ID
				return true
			}
		}
		return false
	})
	if err != nil || id == 0 {
		return err
	}
	if err := c.do(ctx, http.MethodPatch, fmt.Sprintf("%s/%d", path, id), nil, nil, nil); err != nil {
		return err
	}
	c.log.InfoContext(ctx, "invitation_accepted", "project", project, "repo", repo)
	return nil
}
