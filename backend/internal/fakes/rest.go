package fakes

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

const (
	apiPrefix  = "/rest/api/1.0/projects/{p}"
	repoPrefix = apiPrefix + "/repos/{r}"
)

// pullRequest is one PR of a repo.
type pullRequest struct {
	id, version          int
	state                string
	from, to             string // bare branch names
	title, description   string
	reviewers            []string
	author               string
	comments             []*comment
	fromCommit, toCommit string
	// head and base are the branches' commits when the PR was closed; ""
	// while it is open.
	head, base string
}

// comment is one PR comment; parent 0 is a top-level one.
type comment struct {
	id, version int
	text        string
	author      string
	parent      int
	// review is set on a review comment, which only the GitHub API makes; a
	// reply's parent is then the thread's first comment.
	review *reviewSpot
}

func (s *Server) restRoutes(mux *http.ServeMux) {
	h := func(pattern string, f func(http.ResponseWriter, *http.Request, string)) {
		mux.Handle(pattern, s.authed(f))
	}
	h("GET "+apiPrefix, s.getProject)
	h("GET "+apiPrefix+"/repos", s.listRepos)
	h("GET "+repoPrefix, s.getRepo)
	h("GET "+repoPrefix+"/default-branch", s.defaultBranch)
	h("GET "+repoPrefix+"/branches", s.listBranches)
	h("POST "+repoPrefix+"/branches", s.postBranch)
	h("GET "+repoPrefix+"/compare/changes", s.compareChanges)
	h("DELETE /rest/branch-utils/1.0/projects/{p}/repos/{r}/branches", s.deleteBranchREST)
	h("PUT "+repoPrefix+"/browse/{path...}", s.editFile)
	h("GET /rest/default-reviewers/1.0/projects/{p}/repos/{r}/reviewers", s.defaultReviewers)
	h("GET "+repoPrefix+"/pull-requests", s.listPRs)
	h("POST "+repoPrefix+"/pull-requests", s.createPR)
	h("GET "+repoPrefix+"/pull-requests/{id}", s.getPR)
	h("POST "+repoPrefix+"/pull-requests/{id}/decline", s.declinePR)
	h("POST "+repoPrefix+"/pull-requests/{id}/comments", s.postComment)
	h("GET "+repoPrefix+"/pull-requests/{id}/comments/{cid}", s.getComment)
	for _, base := range []string{apiPrefix, repoPrefix} {
		h("GET "+base+"/webhooks", s.listHooks)
		h("POST "+base+"/webhooks", s.createHook)
		h("PUT "+base+"/webhooks/{hid}", s.updateHook)
		h("DELETE "+base+"/webhooks/{hid}", s.deleteHook)
		h("GET "+base+"/permissions/users", s.listPerms)
		h("PUT "+base+"/permissions/users", s.grantPerm)
	}
}

// --- helpers ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeError answers Bitbucket's error shape.
func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"errors": []any{map[string]any{"message": msg}}})
}

func readJSON(r *http.Request, v any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v)
}

// page answers values as one page, sliced by start and limit.
func page[V any](w http.ResponseWriter, r *http.Request, values []V) {
	start, _ := strconv.Atoi(r.URL.Query().Get("start"))
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || limit <= 0 {
		limit = 25
	}
	if values == nil {
		values = []V{}
	}
	start = min(max(start, 0), len(values))
	end := min(start+limit, len(values))
	out := map[string]any{"values": values[start:end], "start": start, "size": end - start, "limit": limit,
		"isLastPage": end == len(values)}
	if end < len(values) {
		out["nextPageStart"] = end
	}
	writeJSON(w, http.StatusOK, out)
}

func userJSON(name string) map[string]any {
	return map[string]any{"name": name, "slug": name, "displayName": name, "active": true}
}

func repoRefJSON(projectKey, slug string) map[string]any {
	return map[string]any{"slug": slug, "name": slug, "project": map[string]any{"key": projectKey}}
}

// repoOf is the request's repo; it answers 404 and returns nil for none.
// s.mu held.
func (s *Server) repoOf(w http.ResponseWriter, r *http.Request) *repo {
	rp := s.findRepo(r.PathValue("p"), r.PathValue("r"))
	if rp == nil {
		writeError(w, http.StatusNotFound, "Repository "+r.PathValue("p")+"/"+r.PathValue("r")+" does not exist.")
	}
	return rp
}

// lookupRepo is repoOf taking and dropping s.mu.
func (s *Server) lookupRepo(w http.ResponseWriter, r *http.Request) *repo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.repoOf(w, r)
}

func (s *Server) repoJSON(req *http.Request, rp *repo) map[string]any {
	return map[string]any{
		"id": rp.id, "slug": rp.slug, "name": rp.slug, "archived": false, "state": "AVAILABLE",
		"project": map[string]any{"key": rp.project},
		"links": map[string]any{"clone": []any{
			map[string]any{"href": s.cloneURL(req, rp), "name": "http"},
		}},
	}
}

// --- projects, repos, branches ---

func (s *Server) getProject(w http.ResponseWriter, r *http.Request, _ string) {
	s.mu.Lock()
	p := s.findProject(r.PathValue("p"))
	s.mu.Unlock()
	if p == nil {
		writeError(w, http.StatusNotFound, "Project "+r.PathValue("p")+" does not exist.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"key": p.key, "name": p.key})
}

func (s *Server) listRepos(w http.ResponseWriter, r *http.Request, _ string) {
	s.mu.Lock()
	p := s.findProject(r.PathValue("p"))
	var out []map[string]any
	if p != nil {
		for _, rp := range p.repos {
			out = append(out, s.repoJSON(r, rp))
		}
	}
	s.mu.Unlock()
	if p == nil {
		writeError(w, http.StatusNotFound, "Project "+r.PathValue("p")+" does not exist.")
		return
	}
	page(w, r, out)
}

func (s *Server) getRepo(w http.ResponseWriter, r *http.Request, _ string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rp := s.repoOf(w, r); rp != nil {
		writeJSON(w, http.StatusOK, s.repoJSON(r, rp))
	}
}

func (s *Server) defaultBranch(w http.ResponseWriter, r *http.Request, _ string) {
	if rp := s.lookupRepo(w, r); rp != nil {
		writeJSON(w, http.StatusOK, map[string]any{"id": "refs/heads/main", "displayId": "main", "type": "BRANCH"})
	}
}

func branchJSON(name, commit string) map[string]any {
	return map[string]any{"id": "refs/heads/" + name, "displayId": name, "type": "BRANCH", "latestCommit": commit,
		"isDefault": name == "main"}
}

// listBranches reads the branches from git on every call: a push moves them.
func (s *Server) listBranches(w http.ResponseWriter, r *http.Request, _ string) {
	rp := s.lookupRepo(w, r)
	if rp == nil {
		return
	}
	bs, err := s.branches(rp.dir)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	filter := r.URL.Query().Get("filterText")
	var out []map[string]any
	for _, b := range bs {
		if strings.Contains(b[0], filter) {
			out = append(out, branchJSON(b[0], b[1]))
		}
	}
	page(w, r, out)
}

// compareChanges answers the changes in from that to lacks, measured from
// their merge base: from a commit to one of its ancestors the changes since
// then, the other way round none. A commit git does not know is a 404.
func (s *Server) compareChanges(w http.ResponseWriter, r *http.Request, _ string) {
	rp := s.lookupRepo(w, r)
	if rp == nil {
		return
	}
	from, to := r.URL.Query().Get("from"), r.URL.Query().Get("to")
	changes, err := s.changes(rp.dir, from, to)
	switch {
	case errors.Is(err, errNoCommit):
		writeError(w, http.StatusNotFound, err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		page(w, r, changes)
	}
}

func (s *Server) postBranch(w http.ResponseWriter, r *http.Request, _ string) {
	rp := s.lookupRepo(w, r)
	if rp == nil {
		return
	}
	var body struct{ Name, StartPoint string }
	if err := readJSON(r, &body); err != nil || body.Name == "" || body.StartPoint == "" {
		writeError(w, http.StatusBadRequest, "name and startPoint are required")
		return
	}
	name := strings.TrimPrefix(body.Name, "refs/heads/")
	switch err := s.createBranch(rp.dir, name, body.StartPoint); {
	case errors.Is(err, errExists):
		writeError(w, http.StatusConflict, "Branch "+name+" already exists.")
	case errors.Is(err, errNoBranch):
		writeError(w, http.StatusBadRequest, err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		head, _ := s.head(rp.dir, name)
		writeJSON(w, http.StatusOK, branchJSON(name, head))
	}
}

func (s *Server) deleteBranchREST(w http.ResponseWriter, r *http.Request, _ string) {
	rp := s.lookupRepo(w, r)
	if rp == nil {
		return
	}
	var body struct{ Name string }
	if err := readJSON(r, &body); err != nil || body.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	switch err := s.deleteBranch(rp.dir, strings.TrimPrefix(body.Name, "refs/heads/")); {
	case errors.Is(err, errNoBranch):
		writeError(w, http.StatusNotFound, "Branch "+body.Name+" does not exist.")
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// editFile is the browse PUT: the multipart file edit committing content
// on branch.
func (s *Server) editFile(w http.ResponseWriter, r *http.Request, user string) {
	rp := s.lookupRepo(w, r)
	if rp == nil {
		return
	}
	if r.Header.Get("X-Atlassian-Token") != "no-check" {
		writeError(w, http.StatusForbidden, "XSRF check failed")
		return
	}
	form, err := readForm(w, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	content, ok := form["content"]
	if !ok {
		writeError(w, http.StatusBadRequest, "content is required")
		return
	}
	branch := string(form["branch"])
	msg := string(form["message"])
	if msg == "" {
		msg = "edit by " + user
	}
	commit, err := s.commitFiles(rp.dir, branch, string(form["sourceCommitId"]),
		map[string][]byte{r.PathValue("path"): content}, msg, false)
	switch {
	case errors.Is(err, errNoBranch):
		writeError(w, http.StatusNotFound, "Branch "+branch+" does not exist.")
	case errors.Is(err, errMoved), errors.Is(err, errExists):
		writeError(w, http.StatusConflict, err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		writeJSON(w, http.StatusOK, map[string]any{"id": commit, "displayId": commit[:11], "message": msg})
	}
}

// readForm is a multipart body's parts by field name, the body capped.
func readForm(w http.ResponseWriter, r *http.Request) (map[string][]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, errors.New("multipart body required")
	}
	form := map[string][]byte{}
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			return form, nil
		}
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(part)
		if err != nil {
			return nil, err
		}
		form[part.FormName()] = body
	}
}

func (s *Server) defaultReviewers(w http.ResponseWriter, r *http.Request, _ string) {
	if rp := s.lookupRepo(w, r); rp != nil {
		writeJSON(w, http.StatusOK, []any{})
	}
}

// --- pull requests and comments ---

func (s *Server) prJSON(rp *repo, pr *pullRequest) map[string]any {
	ref := func(branch, commit string) map[string]any {
		return map[string]any{"id": "refs/heads/" + branch, "displayId": branch, "latestCommit": commit,
			"repository": repoRefJSON(rp.project, rp.slug)}
	}
	var reviewers []any
	for _, name := range pr.reviewers {
		reviewers = append(reviewers, map[string]any{"user": userJSON(name)})
	}
	return map[string]any{"id": pr.id, "version": pr.version, "state": pr.state, "open": pr.state == "OPEN",
		"title": pr.title, "description": pr.description, "author": map[string]any{"user": userJSON(pr.author)},
		"reviewers": reviewers, "fromRef": ref(pr.from, pr.fromCommit), "toRef": ref(pr.to, pr.toCommit)}
}

// prOf is the request's PR; it answers 404 and returns nil for none. s.mu
// held.
func (s *Server) prOf(w http.ResponseWriter, r *http.Request) (*repo, *pullRequest) {
	rp := s.repoOf(w, r)
	if rp == nil {
		return nil, nil
	}
	id, _ := strconv.Atoi(r.PathValue("id"))
	for _, pr := range rp.prs {
		if pr.id == id {
			return rp, pr
		}
	}
	writeError(w, http.StatusNotFound, "Pull request "+r.PathValue("id")+" does not exist.")
	return nil, nil
}

func (s *Server) listPRs(w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	state := strings.ToUpper(q.Get("state"))
	if state == "" {
		state = "OPEN"
	}
	at := strings.TrimPrefix(q.Get("at"), "refs/heads/")
	outgoing := !strings.EqualFold(q.Get("direction"), "INCOMING")
	s.mu.Lock()
	rp := s.repoOf(w, r)
	if rp == nil {
		s.mu.Unlock()
		return
	}
	var out []map[string]any
	for _, pr := range slices.Backward(rp.prs) {
		if state != "ALL" && pr.state != state {
			continue
		}
		if at != "" && ((outgoing && pr.from != at) || (!outgoing && pr.to != at)) {
			continue
		}
		out = append(out, s.prJSON(rp, pr))
	}
	s.mu.Unlock()
	page(w, r, out)
}

func (s *Server) createPR(w http.ResponseWriter, r *http.Request, user string) {
	var body struct {
		Title, Description string
		FromRef, ToRef     struct{ ID string }
		Reviewers          []struct{ User struct{ Name string } }
	}
	if err := readJSON(r, &body); err != nil || body.Title == "" {
		writeError(w, http.StatusBadRequest, "title, fromRef and toRef are required")
		return
	}
	rp := s.lookupRepo(w, r)
	if rp == nil {
		return
	}
	from := strings.TrimPrefix(body.FromRef.ID, "refs/heads/")
	to := strings.TrimPrefix(body.ToRef.ID, "refs/heads/")
	fromCommit, err1 := s.head(rp.dir, from)
	toCommit, err2 := s.head(rp.dir, to)
	if err1 != nil || err2 != nil {
		writeError(w, http.StatusBadRequest, "fromRef and toRef must be existing branches")
		return
	}
	s.mu.Lock()
	for _, pr := range rp.prs {
		if pr.state == "OPEN" && pr.from == from && pr.to == to {
			s.mu.Unlock()
			writeError(w, http.StatusConflict, "Only one pull request may be open for a given source and target branch")
			return
		}
	}
	pr := &pullRequest{id: len(rp.prs) + 1, state: "OPEN", from: from, to: to, title: body.Title,
		description: body.Description, author: user, fromCommit: fromCommit, toCommit: toCommit}
	for _, rv := range body.Reviewers {
		pr.reviewers = append(pr.reviewers, rv.User.Name)
	}
	rp.prs = append(rp.prs, pr)
	out := s.prJSON(rp, pr)
	s.mu.Unlock()
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) getPR(w http.ResponseWriter, r *http.Request, _ string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rp, pr := s.prOf(w, r); pr != nil {
		writeJSON(w, http.StatusOK, s.prJSON(rp, pr))
	}
}

// declinePR declines an open PR and delivers pr:declined.
func (s *Server) declinePR(w http.ResponseWriter, r *http.Request, user string) {
	s.mu.Lock()
	rp, pr := s.prOf(w, r)
	s.mu.Unlock()
	if pr == nil {
		return
	}
	head, base := s.pullCommits(rp, pr)
	prOut, ok := s.closePR(rp, pr, "DECLINED", user, head, base)
	if !ok {
		writeError(w, http.StatusConflict, "Pull request is not open")
		return
	}
	writeJSON(w, http.StatusOK, prOut)
}

// closePR moves an open PR to state (DECLINED or MERGED), its branches'
// commits then being head and base, and delivers the event to Bitbucket and
// GitHub hooks; false when the PR is not open.
func (s *Server) closePR(rp *repo, pr *pullRequest, state, user, head, base string) (map[string]any, bool) {
	event := "pr:" + strings.ToLower(state)
	s.mu.Lock()
	if pr.state != "OPEN" {
		s.mu.Unlock()
		return nil, false
	}
	pr.state, pr.head, pr.base = state, head, base
	pr.version++
	prOut := s.prJSON(rp, pr)
	ds := s.deliveriesFor(rp, event)
	ghDs := s.ghDeliveriesFor(rp, "pull_request")
	s.mu.Unlock()
	s.deliver(ds, map[string]any{"eventKey": event, "actor": userJSON(user), "pullRequest": prOut})
	s.send(ghDs, ghPullEvent(rp, pr.id, "closed", state, user))
	return prOut, true
}

func commentJSON(c *comment) map[string]any {
	return map[string]any{"id": c.id, "version": c.version, "text": c.text, "author": userJSON(c.author)}
}

// postComment adds a comment or a reply and delivers pr:comment:added.
func (s *Server) postComment(w http.ResponseWriter, r *http.Request, user string) {
	var body struct {
		Text   string
		Parent *struct{ ID int }
	}
	if err := readJSON(r, &body); err != nil || strings.TrimSpace(body.Text) == "" {
		writeError(w, http.StatusBadRequest, "text is required")
		return
	}
	s.mu.Lock()
	rp, pr := s.prOf(w, r)
	if pr == nil {
		s.mu.Unlock()
		return
	}
	c := &comment{text: body.Text, author: user}
	if body.Parent != nil {
		if !slices.ContainsFunc(pr.comments, func(o *comment) bool { return o.id == body.Parent.ID }) {
			s.mu.Unlock()
			writeError(w, http.StatusBadRequest, "parent comment does not exist")
			return
		}
		c.parent = body.Parent.ID
	}
	ds, event := s.addComment(rp, pr, c)
	out := commentJSON(c)
	s.mu.Unlock()
	s.deliver(ds, event)
	writeJSON(w, http.StatusCreated, out)
}

// addComment numbers c, puts it on pr and returns its Bitbucket event, to
// be delivered once s.mu is released. s.mu held.
func (s *Server) addComment(rp *repo, pr *pullRequest, c *comment) ([]pending, map[string]any) {
	s.nextNote++
	c.id = s.nextNote
	pr.comments = append(pr.comments, c)
	event := map[string]any{"eventKey": "pr:comment:added", "actor": userJSON(c.author),
		"pullRequest": s.prJSON(rp, pr), "comment": commentJSON(c)}
	if c.parent != 0 {
		event["commentParentId"] = c.parent
	}
	return s.deliveriesFor(rp, "pr:comment:added"), event
}

func (s *Server) getComment(w http.ResponseWriter, r *http.Request, _ string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, pr := s.prOf(w, r)
	if pr == nil {
		return
	}
	cid, _ := strconv.Atoi(r.PathValue("cid"))
	for _, c := range pr.comments {
		if c.id == cid {
			writeJSON(w, http.StatusOK, commentJSON(c))
			return
		}
	}
	writeError(w, http.StatusNotFound, "Comment "+r.PathValue("cid")+" does not exist.")
}

// --- snapshots for tests ---

// PR is a pull request as the fake holds it.
type PR struct {
	ID       int
	State    string
	From, To string
	Title    string
	Comments []Comment
}

// Comment is a PR comment as the fake holds it; Parent 0 is top-level.
type Comment struct {
	ID, Parent   int
	Author, Text string
}

// PRs are the repo's pull requests, oldest first.
func (s *Server) PRs(projectKey, slug string) []PR {
	s.mu.Lock()
	defer s.mu.Unlock()
	rp := s.findRepo(projectKey, slug)
	if rp == nil {
		return nil
	}
	var out []PR
	for _, pr := range rp.prs {
		p := PR{ID: pr.id, State: pr.state, From: pr.from, To: pr.to, Title: pr.title}
		for _, c := range pr.comments {
			p.Comments = append(p.Comments, Comment{ID: c.id, Parent: c.parent, Author: c.author, Text: c.text})
		}
		out = append(out, p)
	}
	return out
}
