package fakes

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

const (
	ghPrefix = "/api/v3"
	ghRepo   = ghPrefix + "/repos/{p}/{r}"
)

// errConflict is a merge git cannot do by itself.
var errConflict = errors.New("merge conflict")

// reviewSpot is where a review comment sits.
type reviewSpot struct {
	path   string
	line   int
	commit string
	id     int // pull_request_review_id
}

// ghHook is a webhook registered through the GitHub API, on one repo.
type ghHook struct {
	id            int
	project, repo string
	url, secret   string
	contentType   string
	insecureSSL   string
	active        bool
	events        []string
}

// invite is a collaborator invitation not accepted yet.
type invite struct {
	id   int
	repo *repo
	user string
}

func (s *Server) githubRoutes(mux *http.ServeMux) {
	h := func(pattern string, f func(http.ResponseWriter, *http.Request, string)) {
		mux.Handle(pattern, s.ghAuthed(f))
	}
	// Whatever is not served is GitHub's JSON 404 too.
	h(ghPrefix+"/", func(w http.ResponseWriter, _ *http.Request, _ string) { ghNotFound(w) })
	h("GET "+ghPrefix+"/users/{p}", s.ghGetUser)
	h("GET "+ghRepo, s.ghGetRepo)
	h("GET "+ghRepo+"/git/ref/heads/{branch...}", s.ghGetRef)
	h("POST "+ghRepo+"/git/refs", s.ghCreateRef)
	h("DELETE "+ghRepo+"/git/refs/heads/{branch...}", s.ghDeleteRef)
	h("GET "+ghRepo+"/compare/{basehead...}", s.ghCompare)
	h("PUT "+ghRepo+"/contents/{path...}", s.ghPutContents)
	h("GET "+ghRepo+"/pulls", s.ghListPulls)
	h("POST "+ghRepo+"/pulls", s.ghCreatePull)
	h("GET "+ghRepo+"/pulls/{id}", s.ghGetPull)
	h("PATCH "+ghRepo+"/pulls/{id}", s.ghPatchPull)
	h("PUT "+ghRepo+"/pulls/{id}/merge", s.ghMergePull)
	h("GET "+ghRepo+"/pulls/{id}/files", s.ghPullFiles)
	h("GET "+ghRepo+"/pulls/{id}/comments", s.ghListComments)
	h("POST "+ghRepo+"/pulls/{id}/comments", s.ghPostComment)
	h("GET "+ghRepo+"/hooks", s.ghListHooks)
	h("POST "+ghRepo+"/hooks", s.ghCreateHook)
	h("PATCH "+ghRepo+"/hooks/{hid}", s.ghPatchHook)
	h("DELETE "+ghRepo+"/hooks/{hid}", s.ghDeleteHook)
	h("GET "+ghRepo+"/collaborators/{user}/permission", s.ghGetPermission)
	h("PUT "+ghRepo+"/collaborators/{user}", s.ghInvite)
	h("DELETE "+ghRepo+"/collaborators/{user}", s.ghRemoveCollaborator)
	h("GET "+ghPrefix+"/user/repository_invitations", s.ghListInvites)
	h("PATCH "+ghPrefix+"/user/repository_invitations/{iid}", s.ghAcceptInvite)
}

// --- helpers ---

// ghAuthed answers 401 to a request without a known token.
func (s *Server) ghAuthed(h func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := s.user(r)
		if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "token "); ok {
			u = s.opt.Tokens[tok]
		}
		if u == "" {
			ghError(w, http.StatusUnauthorized, "Bad credentials")
			return
		}
		h(w, r, u)
	}
}

// ghError answers GitHub's error shape.
func ghError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"message": msg})
}

func ghNotFound(w http.ResponseWriter) { ghError(w, http.StatusNotFound, "Not Found") }

// ghBody decodes the request into v; it answers 400 and returns false when
// that fails.
func ghBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := readJSON(r, v); err != nil {
		ghError(w, http.StatusBadRequest, "Problems parsing JSON")
		return false
	}
	return true
}

// ghPage answers values as one page, sliced by page and per_page, with a
// Link header to the next one.
func ghPage[V any](s *Server, w http.ResponseWriter, r *http.Request, values []V) {
	q := r.URL.Query()
	per, err := strconv.Atoi(q.Get("per_page"))
	if err != nil || per <= 0 {
		per = 30
	}
	per = min(per, 100)
	n, _ := strconv.Atoi(q.Get("page"))
	// No page lies past len(values)+1; the bound keeps n*per from overflowing.
	n = min(max(n, 1), len(values)+1)
	start := min((n-1)*per, len(values))
	end := min(start+per, len(values))
	if end < len(values) {
		q.Set("page", strconv.Itoa(n+1))
		q.Set("per_page", strconv.Itoa(per))
		w.Header().Set("Link", "<"+s.baseURL(r)+r.URL.EscapedPath()+"?"+q.Encode()+`>; rel="next"`)
	}
	writeJSON(w, http.StatusOK, append([]V{}, values[start:end]...))
}

func ghUserJSON(login string) map[string]any { return map[string]any{"login": login} }

// ghRepoRefJSON is the repo as events and invitations name it.
func ghRepoRefJSON(rp *repo) map[string]any {
	return map[string]any{"name": rp.slug, "full_name": rp.project + "/" + rp.slug, "owner": ghUserJSON(rp.project)}
}

// ghRepoOf is the request's repo; it answers 404 and returns nil for none.
func (s *Server) ghRepoOf(w http.ResponseWriter, r *http.Request) *repo {
	s.mu.Lock()
	rp := s.findRepo(r.PathValue("p"), r.PathValue("r"))
	s.mu.Unlock()
	if rp == nil {
		ghNotFound(w)
	}
	return rp
}

// ghPullOf is the request's PR; it answers 404 and returns nil for none.
func (s *Server) ghPullOf(w http.ResponseWriter, r *http.Request) (*repo, *pullRequest) {
	rp := s.ghRepoOf(w, r)
	if rp == nil {
		return nil, nil
	}
	id, _ := strconv.Atoi(r.PathValue("id"))
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, pr := range rp.prs {
		if pr.id == id {
			return rp, pr
		}
	}
	ghNotFound(w)
	return nil, nil
}

// ghHead is the commit branch points at, false for none. Unlike head it
// takes the name exactly: "a" does not find "a/b".
func (s *Server) ghHead(dir, branch string) (string, bool) {
	commit, err := s.gitIn(dir, nil, nil, "rev-parse", "--verify", "-q", "refs/heads/"+branch)
	return commit, err == nil
}

// --- users, repos, refs, contents ---

func (s *Server) ghGetUser(w http.ResponseWriter, r *http.Request, _ string) {
	s.mu.Lock()
	p := s.findProject(r.PathValue("p"))
	s.mu.Unlock()
	if p == nil {
		ghNotFound(w)
		return
	}
	writeJSON(w, http.StatusOK, ghUserJSON(p.key))
}

func (s *Server) ghGetRepo(w http.ResponseWriter, r *http.Request, _ string) {
	rp := s.ghRepoOf(w, r)
	if rp == nil {
		return
	}
	out := ghRepoRefJSON(rp)
	out["id"], out["archived"], out["default_branch"], out["clone_url"] = rp.id, false, "main", s.cloneURL(r, rp)
	out["private"], out["visibility"] = !rp.public, "private"
	if rp.public {
		out["visibility"] = "public"
	}
	writeJSON(w, http.StatusOK, out)
}

func ghRefJSON(branch, commit string) map[string]any {
	return map[string]any{"ref": "refs/heads/" + branch, "object": map[string]any{"sha": commit}}
}

func (s *Server) ghGetRef(w http.ResponseWriter, r *http.Request, _ string) {
	rp := s.ghRepoOf(w, r)
	if rp == nil {
		return
	}
	branch := r.PathValue("branch")
	commit, ok := s.ghHead(rp.dir, branch)
	if !ok {
		ghNotFound(w)
		return
	}
	writeJSON(w, http.StatusOK, ghRefJSON(branch, commit))
}

func (s *Server) ghCreateRef(w http.ResponseWriter, r *http.Request, _ string) {
	rp := s.ghRepoOf(w, r)
	if rp == nil {
		return
	}
	var body struct{ Ref, SHA string }
	if !ghBody(w, r, &body) {
		return
	}
	branch, ok := strings.CutPrefix(body.Ref, "refs/heads/")
	if !ok || branch == "" || body.SHA == "" {
		ghError(w, http.StatusUnprocessableEntity, "ref (refs/heads/...) and sha are required")
		return
	}
	switch err := s.createBranch(rp.dir, branch, body.SHA); {
	case errors.Is(err, errExists):
		ghError(w, http.StatusUnprocessableEntity, "Reference already exists")
	case errors.Is(err, errNoBranch):
		ghError(w, http.StatusUnprocessableEntity, "Object does not exist")
	case err != nil:
		ghError(w, http.StatusUnprocessableEntity, err.Error())
	default:
		commit, _ := s.ghHead(rp.dir, branch)
		writeJSON(w, http.StatusCreated, ghRefJSON(branch, commit))
	}
}

func (s *Server) ghDeleteRef(w http.ResponseWriter, r *http.Request, _ string) {
	rp := s.ghRepoOf(w, r)
	if rp == nil {
		return
	}
	branch := r.PathValue("branch")
	err := errNoBranch
	if _, ok := s.ghHead(rp.dir, branch); ok {
		err = s.deleteBranch(rp.dir, branch)
	}
	switch {
	case errors.Is(err, errNoBranch):
		ghError(w, http.StatusUnprocessableEntity, "Reference does not exist")
	case err != nil:
		ghError(w, http.StatusInternalServerError, err.Error())
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// ghFiles are the files changed in head since its merge base with base.
func (s *Server) ghFiles(dir, base, head string) ([]map[string]any, error) {
	changes, err := s.changes(dir, head, base)
	if err != nil {
		return nil, err
	}
	status := map[any]string{"ADD": "added", "MODIFY": "modified", "DELETE": "removed", "MOVE": "renamed", "COPY": "copied"}
	files := []map[string]any{}
	for _, c := range changes {
		files = append(files, map[string]any{"filename": c["path"].(map[string]any)["toString"], "status": status[c["type"]]})
	}
	return files, nil
}

func (s *Server) ghCompare(w http.ResponseWriter, r *http.Request, _ string) {
	rp := s.ghRepoOf(w, r)
	if rp == nil {
		return
	}
	base, head, ok := strings.Cut(r.PathValue("basehead"), "...")
	if !ok {
		ghNotFound(w)
		return
	}
	files, err := s.ghFiles(rp.dir, base, head)
	switch {
	case errors.Is(err, errNoCommit):
		ghNotFound(w)
	case err != nil:
		ghError(w, http.StatusInternalServerError, err.Error())
	default:
		writeJSON(w, http.StatusOK, map[string]any{"files": files})
	}
}

// ghPutContents commits one file on a branch. sha is the blob the file
// replaces, required when there is one.
func (s *Server) ghPutContents(w http.ResponseWriter, r *http.Request, user string) {
	rp := s.ghRepoOf(w, r)
	if rp == nil {
		return
	}
	var body struct{ Message, Content, Branch, SHA string }
	if !ghBody(w, r, &body) {
		return
	}
	content, err := base64.StdEncoding.DecodeString(body.Content) // skips line breaks
	if err != nil {
		ghError(w, http.StatusUnprocessableEntity, "content is not valid Base64")
		return
	}
	if body.Branch == "" {
		body.Branch = "main"
	}
	if body.Message == "" {
		body.Message = "edit by " + user
	}
	head, ok := s.ghHead(rp.dir, body.Branch)
	if !ok {
		ghError(w, http.StatusNotFound, "Branch "+body.Branch+" not found")
		return
	}
	path := r.PathValue("path")
	old, err := s.gitIn(rp.dir, nil, nil, "rev-parse", "--verify", "-q", head+":"+path)
	if err != nil {
		old = ""
	}
	switch {
	case old != "" && body.SHA == "":
		ghError(w, http.StatusUnprocessableEntity, `Invalid request. "sha" wasn't supplied.`)
		return
	case body.SHA != old:
		ghError(w, http.StatusConflict, path+" does not match "+body.SHA)
		return
	}
	commit, err := s.commitFiles(rp.dir, body.Branch, head, map[string][]byte{path: content}, body.Message, false)
	switch {
	case errors.Is(err, errMoved), errors.Is(err, errNoBranch):
		ghError(w, http.StatusConflict, err.Error())
	case err != nil:
		ghError(w, http.StatusInternalServerError, err.Error())
	default:
		writeJSON(w, http.StatusCreated, map[string]any{"content": map[string]any{"path": path},
			"commit": map[string]any{"sha": commit}})
	}
}

// --- pull requests ---

// pullCommits are the commits of the PR's branches: the current ones while
// it is open, those at close time after. A branch that is gone counts with
// its commit at the PR's creation.
func (s *Server) pullCommits(rp *repo, pr *pullRequest) (head, base string) {
	s.mu.Lock()
	open := pr.state == "OPEN"
	head, base = pr.head, pr.base
	s.mu.Unlock()
	if !open {
		return head, base
	}
	var ok bool
	if head, ok = s.ghHead(rp.dir, pr.from); !ok {
		head = pr.fromCommit
	}
	if base, ok = s.ghHead(rp.dir, pr.to); !ok {
		base = pr.toCommit
	}
	return head, base
}

func ghState(state string) string {
	if state == "OPEN" {
		return "open"
	}
	return "closed"
}

func (s *Server) ghPullJSON(rp *repo, pr *pullRequest) map[string]any {
	head, _ := s.pullCommits(rp, pr)
	s.mu.Lock()
	state := pr.state
	s.mu.Unlock()
	return map[string]any{"number": pr.id, "state": ghState(state), "merged": state == "MERGED",
		"head": map[string]any{"ref": pr.from, "sha": head}, "base": map[string]any{"ref": pr.to}}
}

// ghPullEvent is the pull_request event of a PR now in state.
func ghPullEvent(rp *repo, number int, action, state, user string) map[string]any {
	return map[string]any{"action": action, "number": number,
		"pull_request": map[string]any{"number": number, "state": ghState(state), "merged": state == "MERGED"},
		"repository":   ghRepoRefJSON(rp), "sender": ghUserJSON(user)}
}

func (s *Server) ghListPulls(w http.ResponseWriter, r *http.Request, _ string) {
	rp := s.ghRepoOf(w, r)
	if rp == nil {
		return
	}
	q := r.URL.Query()
	state := q.Get("state")
	if state == "" {
		state = "open"
	}
	// GitHub ignores a head filter without an owner.
	owner, branch, filtered := strings.Cut(q.Get("head"), ":")
	var prs []*pullRequest
	s.mu.Lock()
	for _, pr := range slices.Backward(rp.prs) {
		if state != "all" && ghState(pr.state) != state {
			continue
		}
		if filtered && (owner != rp.project || pr.from != branch) {
			continue
		}
		prs = append(prs, pr)
	}
	s.mu.Unlock()
	var out []map[string]any
	for _, pr := range prs {
		out = append(out, s.ghPullJSON(rp, pr))
	}
	ghPage(s, w, r, out)
}

// openPullFor reports whether branch is the head of an open PR. s.mu held.
func openPullFor(rp *repo, branch string) bool {
	return slices.ContainsFunc(rp.prs, func(pr *pullRequest) bool { return pr.state == "OPEN" && pr.from == branch })
}

func (s *Server) ghCreatePull(w http.ResponseWriter, r *http.Request, user string) {
	rp := s.ghRepoOf(w, r)
	if rp == nil {
		return
	}
	var body struct{ Title, Body, Head, Base string }
	if !ghBody(w, r, &body) {
		return
	}
	from := strings.TrimPrefix(body.Head, rp.project+":")
	head, ok1 := s.ghHead(rp.dir, from)
	base, ok2 := s.ghHead(rp.dir, body.Base)
	if body.Title == "" || !ok1 || !ok2 {
		ghError(w, http.StatusUnprocessableEntity, "Validation Failed: title, an existing head and an existing base are required")
		return
	}
	s.mu.Lock()
	if openPullFor(rp, from) {
		s.mu.Unlock()
		ghError(w, http.StatusUnprocessableEntity, "Validation Failed: A pull request already exists for "+rp.project+":"+from+".")
		return
	}
	pr := &pullRequest{id: len(rp.prs) + 1, state: "OPEN", from: from, to: body.Base, title: body.Title,
		description: body.Body, author: user, fromCommit: head, toCommit: base}
	rp.prs = append(rp.prs, pr)
	s.mu.Unlock()
	writeJSON(w, http.StatusCreated, s.ghPullJSON(rp, pr))
}

func (s *Server) ghGetPull(w http.ResponseWriter, r *http.Request, _ string) {
	if rp, pr := s.ghPullOf(w, r); pr != nil {
		writeJSON(w, http.StatusOK, s.ghPullJSON(rp, pr))
	}
}

// ghPatchPull closes or reopens a PR; the state it is in already changes
// nothing.
func (s *Server) ghPatchPull(w http.ResponseWriter, r *http.Request, user string) {
	rp, pr := s.ghPullOf(w, r)
	if pr == nil {
		return
	}
	var body struct{ State string }
	if !ghBody(w, r, &body) {
		return
	}
	switch body.State {
	case "":
	case "closed":
		head, base := s.pullCommits(rp, pr)
		s.closePR(rp, pr, "DECLINED", user, head, base)
	case "open":
		if !s.reopen(rp, pr, user) {
			ghError(w, http.StatusUnprocessableEntity, "Validation Failed: state cannot be changed")
			return
		}
	default:
		ghError(w, http.StatusUnprocessableEntity, "Validation Failed: state must be open or closed")
		return
	}
	writeJSON(w, http.StatusOK, s.ghPullJSON(rp, pr))
}

// reopen opens a PR closed without a merge again; false when it was merged,
// its branch is gone or another open PR has the branch.
func (s *Server) reopen(rp *repo, pr *pullRequest, user string) bool {
	_, exists := s.ghHead(rp.dir, pr.from)
	s.mu.Lock()
	if pr.state == "OPEN" {
		s.mu.Unlock()
		return true
	}
	if pr.state == "MERGED" || !exists || openPullFor(rp, pr.from) {
		s.mu.Unlock()
		return false
	}
	pr.state, pr.head, pr.base = "OPEN", "", ""
	pr.version++
	ds := s.ghDeliveriesFor(rp, "pull_request")
	s.mu.Unlock()
	s.send(ds, ghPullEvent(rp, pr.id, "reopened", "OPEN", user))
	return true
}

func (s *Server) ghMergePull(w http.ResponseWriter, r *http.Request, user string) {
	rp, pr := s.ghPullOf(w, r)
	if pr == nil {
		return
	}
	s.mu.Lock()
	open := pr.state == "OPEN"
	s.mu.Unlock()
	if !open {
		ghError(w, http.StatusMethodNotAllowed, "Pull Request is not mergeable")
		return
	}
	head, base, err := s.mergeBranch(rp.dir, pr.from, pr.to)
	switch {
	case errors.Is(err, errConflict), errors.Is(err, errNoBranch):
		ghError(w, http.StatusMethodNotAllowed, "Pull Request is not mergeable")
		return
	case err != nil:
		ghError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if _, ok := s.closePR(rp, pr, "MERGED", user, head, base); !ok {
		ghError(w, http.StatusMethodNotAllowed, "Pull Request is not mergeable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"merged": true})
}

// mergeBranch merges from into to, fast-forward when it can, and returns
// both branches' commits from before.
func (s *Server) mergeBranch(dir, from, to string) (head, base string, err error) {
	s.gitMu.Lock()
	defer s.gitMu.Unlock()
	head, ok1 := s.ghHead(dir, from)
	base, ok2 := s.ghHead(dir, to)
	if !ok1 || !ok2 {
		return "", "", errNoBranch
	}
	merged := head
	if _, err := s.gitIn(dir, nil, nil, "merge-base", "--is-ancestor", base, head); err != nil {
		tree, err := s.gitIn(dir, nil, nil, "merge-tree", "--write-tree", base, head)
		if err != nil {
			return "", "", fmt.Errorf("%w: %w", errConflict, err)
		}
		if merged, err = s.gitIn(dir, nil, nil, "commit-tree", tree, "-p", base, "-p", head, "-m",
			"Merge "+from+" into "+to); err != nil {
			return "", "", err
		}
	}
	_, err = s.gitIn(dir, nil, nil, "update-ref", "refs/heads/"+to, merged, base)
	return head, base, err
}

func (s *Server) ghPullFiles(w http.ResponseWriter, r *http.Request, _ string) {
	rp, pr := s.ghPullOf(w, r)
	if pr == nil {
		return
	}
	head, base := s.pullCommits(rp, pr)
	files, err := s.ghFiles(rp.dir, base, head)
	if err != nil {
		ghError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ghPage(s, w, r, files)
}

// --- review comments ---

func ghCommentJSON(c *comment) map[string]any {
	out := map[string]any{"id": c.id, "body": c.text, "path": c.review.path, "line": c.review.line,
		"commit_id": c.review.commit, "user": ghUserJSON(c.author), "author_association": "COLLABORATOR",
		"pull_request_review_id": c.review.id}
	if c.parent != 0 {
		out["in_reply_to_id"] = c.parent
	}
	return out
}

func (s *Server) ghListComments(w http.ResponseWriter, r *http.Request, _ string) {
	_, pr := s.ghPullOf(w, r)
	if pr == nil {
		return
	}
	out := []map[string]any{}
	s.mu.Lock()
	for _, c := range pr.comments {
		if c.review != nil {
			out = append(out, ghCommentJSON(c))
		}
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

// ghPostComment starts a review thread or replies in one, and delivers the
// comment to Bitbucket and GitHub hooks.
func (s *Server) ghPostComment(w http.ResponseWriter, r *http.Request, user string) {
	rp, pr := s.ghPullOf(w, r)
	if pr == nil {
		return
	}
	var body struct {
		Body, Path string
		CommitID   string `json:"commit_id"`
		Line       int
		InReplyTo  int `json:"in_reply_to"`
	}
	if !ghBody(w, r, &body) {
		return
	}
	if strings.TrimSpace(body.Body) == "" {
		ghError(w, http.StatusUnprocessableEntity, "Validation Failed: body is required")
		return
	}
	c := &comment{text: body.Body, author: user}
	if body.InReplyTo == 0 {
		head, base := s.pullCommits(rp, pr)
		files, err := s.ghFiles(rp.dir, base, head)
		if err != nil {
			ghError(w, http.StatusInternalServerError, err.Error())
			return
		}
		switch {
		case body.CommitID != head:
			ghError(w, http.StatusUnprocessableEntity, "Validation Failed: commit_id is not the pull request's head")
			return
		case !slices.ContainsFunc(files, func(f map[string]any) bool { return f["filename"] == body.Path }):
			ghError(w, http.StatusUnprocessableEntity, "Validation Failed: path is not part of the diff")
			return
		case body.Line <= 0:
			ghError(w, http.StatusUnprocessableEntity, "Validation Failed: line is required")
			return
		}
		c.review = &reviewSpot{path: body.Path, line: body.Line, commit: head}
	}
	s.mu.Lock()
	if body.InReplyTo != 0 {
		i := slices.IndexFunc(pr.comments, func(o *comment) bool { return o.id == body.InReplyTo && o.review != nil })
		if i < 0 {
			s.mu.Unlock()
			ghNotFound(w)
			return
		}
		to := pr.comments[i]
		c.parent = to.id
		if to.parent != 0 {
			c.parent = to.parent
		}
		spot := *to.review
		c.review = &spot
	}
	s.nextReview++
	c.review.id = s.nextReview
	ds, event := s.addComment(rp, pr, c)
	out := ghCommentJSON(c)
	ghDs := s.ghDeliveriesFor(rp, "pull_request_review_comment")
	s.mu.Unlock()
	s.deliver(ds, event)
	s.send(ghDs, map[string]any{"action": "created", "comment": out, "pull_request": map[string]any{"number": pr.id},
		"repository": ghRepoRefJSON(rp), "sender": ghUserJSON(user)})
	writeJSON(w, http.StatusCreated, out)
}

// --- webhooks ---

func ghHookJSON(h *ghHook) map[string]any {
	conf := map[string]any{"url": h.url, "content_type": h.contentType, "insecure_ssl": h.insecureSSL}
	if h.secret != "" {
		conf["secret"] = "********"
	}
	return map[string]any{"id": h.id, "name": "web", "active": h.active, "events": h.events, "config": conf}
}

type ghHookBody struct {
	Name   string
	Active *bool
	Events []string
	Config struct {
		URL, Secret string
		ContentType string `json:"content_type"`
		InsecureSSL any    `json:"insecure_ssl"` // "1" or 1
	}
}

// set takes over what b names.
func (h *ghHook) set(b ghHookBody) {
	if b.Active != nil {
		h.active = *b.Active
	}
	if b.Events != nil {
		h.events = b.Events
	}
	if b.Config.URL != "" {
		h.url = b.Config.URL
	}
	if b.Config.Secret != "" {
		h.secret = b.Config.Secret
	}
	if b.Config.ContentType != "" {
		h.contentType = b.Config.ContentType
	}
	if b.Config.InsecureSSL != nil {
		h.insecureSSL = fmt.Sprint(b.Config.InsecureSSL)
	}
}

// ghAdminRepo is the request's repo when user administers it; else it
// answers 404, or denied for a repo that exists, and returns nil.
func (s *Server) ghAdminRepo(w http.ResponseWriter, r *http.Request, user string, denied int) *repo {
	rp := s.ghRepoOf(w, r)
	if rp == nil {
		return nil
	}
	s.mu.Lock()
	admin := s.isAdmin(user, rp.project+"/"+rp.slug)
	s.mu.Unlock()
	switch {
	case admin:
		return rp
	case denied == http.StatusNotFound:
		ghNotFound(w)
	default:
		ghError(w, denied, "Must have admin rights to Repository.")
	}
	return nil
}

func (s *Server) ghListHooks(w http.ResponseWriter, r *http.Request, user string) {
	rp := s.ghAdminRepo(w, r, user, http.StatusNotFound)
	if rp == nil {
		return
	}
	var out []map[string]any
	s.mu.Lock()
	for _, h := range s.ghHooks {
		if h.project == rp.project && h.repo == rp.slug {
			out = append(out, ghHookJSON(h))
		}
	}
	s.mu.Unlock()
	ghPage(s, w, r, out)
}

// ghCreateHook registers a webhook and pings it.
func (s *Server) ghCreateHook(w http.ResponseWriter, r *http.Request, user string) {
	rp := s.ghAdminRepo(w, r, user, http.StatusNotFound)
	if rp == nil {
		return
	}
	var body ghHookBody
	if !ghBody(w, r, &body) {
		return
	}
	if body.Config.URL == "" || (body.Name != "" && body.Name != "web") {
		ghError(w, http.StatusUnprocessableEntity, "Validation Failed: name must be web, config.url is required")
		return
	}
	h := &ghHook{project: rp.project, repo: rp.slug, active: true, events: []string{"push"}, contentType: "form",
		insecureSSL: "0"}
	h.set(body)
	s.mu.Lock()
	s.nextHook++
	h.id = s.nextHook
	s.ghHooks = append(s.ghHooks, h)
	out := ghHookJSON(h)
	var ds []pending
	if h.active {
		ds = append(ds, pending{url: h.url, secret: h.secret, event: "ping", github: true})
	}
	s.mu.Unlock()
	s.send(ds, map[string]any{"zen": "Design for failure.", "hook_id": out["id"]})
	writeJSON(w, http.StatusCreated, out)
}

// ghHookAt is the index of the request's hook on rp; it answers 404 and
// returns -1 for none. s.mu held.
func (s *Server) ghHookAt(w http.ResponseWriter, r *http.Request, rp *repo) int {
	id, _ := strconv.Atoi(r.PathValue("hid"))
	i := slices.IndexFunc(s.ghHooks, func(h *ghHook) bool {
		return h.id == id && h.project == rp.project && h.repo == rp.slug
	})
	if i < 0 {
		ghNotFound(w)
	}
	return i
}

func (s *Server) ghPatchHook(w http.ResponseWriter, r *http.Request, user string) {
	rp := s.ghAdminRepo(w, r, user, http.StatusNotFound)
	if rp == nil {
		return
	}
	var body ghHookBody
	if !ghBody(w, r, &body) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := s.ghHookAt(w, r, rp); i >= 0 {
		s.ghHooks[i].set(body)
		writeJSON(w, http.StatusOK, ghHookJSON(s.ghHooks[i]))
	}
}

func (s *Server) ghDeleteHook(w http.ResponseWriter, r *http.Request, user string) {
	rp := s.ghAdminRepo(w, r, user, http.StatusNotFound)
	if rp == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := s.ghHookAt(w, r, rp); i >= 0 {
		s.ghHooks = slices.Delete(s.ghHooks, i, i+1)
		w.WriteHeader(http.StatusNoContent)
	}
}

// ghDeliveriesFor are the active GitHub hooks on rp that take event. s.mu
// held.
func (s *Server) ghDeliveriesFor(rp *repo, event string) []pending {
	var out []pending
	for _, h := range s.ghHooks {
		if h.active && h.project == rp.project && h.repo == rp.slug && slices.Contains(h.events, event) {
			out = append(out, pending{url: h.url, secret: h.secret, event: event, github: true})
		}
	}
	return out
}

// --- collaborators and invitations ---

// ghPermission is user's permission on rp in GitHub's terms, out of the
// Bitbucket ones. s.mu held.
func (s *Server) ghPermission(rp *repo, user string) string {
	target := rp.project + "/" + rp.slug
	if s.isAdmin(user, target) {
		return "admin"
	}
	for _, t := range []string{target, rp.project} {
		if strings.HasSuffix(s.perms[t][user], "_WRITE") {
			return "write"
		}
	}
	return "none"
}

func (s *Server) ghGetPermission(w http.ResponseWriter, r *http.Request, user string) {
	rp := s.ghAdminRepo(w, r, user, http.StatusForbidden)
	if rp == nil {
		return
	}
	name := r.PathValue("user")
	s.mu.Lock()
	perm := s.ghPermission(rp, name)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"permission": perm, "user": ghUserJSON(name)})
}

// ghInvite invites a user to write on the repo; a pending invitation is
// answered again.
func (s *Server) ghInvite(w http.ResponseWriter, r *http.Request, user string) {
	rp := s.ghAdminRepo(w, r, user, http.StatusForbidden)
	if rp == nil {
		return
	}
	var body struct{ Permission string }
	if !ghBody(w, r, &body) {
		return
	}
	if body.Permission != "push" {
		ghError(w, http.StatusUnprocessableEntity, "Validation Failed: only the permission push is supported")
		return
	}
	name := r.PathValue("user")
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ghPermission(rp, name) != "none" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	i := slices.IndexFunc(s.invites, func(in *invite) bool { return in.repo == rp && in.user == name })
	if i < 0 {
		s.nextInvite++
		i = len(s.invites)
		s.invites = append(s.invites, &invite{id: s.nextInvite, repo: rp, user: name})
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": s.invites[i].id})
}

// ghRemoveCollaborator drops the user's permission on the repo (one on the
// project stays) and any pending invitation.
func (s *Server) ghRemoveCollaborator(w http.ResponseWriter, r *http.Request, user string) {
	rp := s.ghAdminRepo(w, r, user, http.StatusForbidden)
	if rp == nil {
		return
	}
	name := r.PathValue("user")
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.perms[rp.project+"/"+rp.slug], name)
	s.invites = slices.DeleteFunc(s.invites, func(in *invite) bool { return in.repo == rp && in.user == name })
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) ghListInvites(w http.ResponseWriter, r *http.Request, user string) {
	var out []map[string]any
	s.mu.Lock()
	for _, in := range s.invites {
		if in.user == user {
			out = append(out, map[string]any{"id": in.id, "repository": ghRepoRefJSON(in.repo)})
		}
	}
	s.mu.Unlock()
	ghPage(s, w, r, out)
}

// ghAcceptInvite turns the invitation into REPO_WRITE, seen by the
// Bitbucket permission endpoints too.
func (s *Server) ghAcceptInvite(w http.ResponseWriter, r *http.Request, user string) {
	id, _ := strconv.Atoi(r.PathValue("iid"))
	s.mu.Lock()
	i := slices.IndexFunc(s.invites, func(in *invite) bool { return in.id == id && in.user == user })
	if i < 0 {
		s.mu.Unlock()
		ghNotFound(w)
		return
	}
	rp := s.invites[i].repo
	s.invites = slices.Delete(s.invites, i, i+1)
	has := s.ghPermission(rp, user) != "none"
	s.mu.Unlock()
	if !has { // never lower an admin granted meanwhile
		s.Grant(rp.project+"/"+rp.slug, user, "REPO_WRITE")
	}
	w.WriteHeader(http.StatusNoContent)
}
