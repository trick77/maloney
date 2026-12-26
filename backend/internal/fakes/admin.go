package fakes

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/trick77/ship/kit/logging"
)

// hook is a registered webhook on a project (repo "") or one repo.
type hook struct {
	id            int
	project, repo string
	name, url     string
	active        bool
	events        []string
	secret        string
	sslVerify     bool
}

// Delivery is one webhook delivery the fake made.
type Delivery struct {
	URL, Event string
	// Status is the receiver's answer, 0 when it could not be reached.
	Status int
}

// target is the request's project or repo key, "PROJ" or "PROJ/repo", and
// whether it exists. s.mu held.
func (s *Server) target(r *http.Request) (string, bool) {
	p, rp := r.PathValue("p"), r.PathValue("r")
	if rp == "" {
		return p, s.findProject(p) != nil
	}
	return p + "/" + rp, s.findRepo(p, rp) != nil
}

// isAdmin reports whether user administers the target (or its project).
// s.mu held.
func (s *Server) isAdmin(user, target string) bool {
	if user == AdminUser {
		return true
	}
	project, _, _ := strings.Cut(target, "/")
	for _, t := range []string{target, project} {
		if strings.HasSuffix(s.perms[t][user], "_ADMIN") {
			return true
		}
	}
	return false
}

// adminTarget is the request's target when user administers it; else it
// answers 404 or 403 and returns "". s.mu held.
func (s *Server) adminTarget(w http.ResponseWriter, r *http.Request, user string) string {
	t, ok := s.target(r)
	switch {
	case !ok:
		writeError(w, http.StatusNotFound, t+" does not exist.")
		return ""
	case !s.isAdmin(user, t):
		writeError(w, http.StatusForbidden, "You are not permitted to access this resource")
		return ""
	}
	return t
}

func hookJSON(h *hook) map[string]any {
	conf := map[string]any{}
	if h.secret != "" {
		// Bitbucket never returns the secret, only that one is set.
		conf["createdBy"] = "fakes"
	}
	return map[string]any{"id": h.id, "name": h.name, "url": h.url, "active": h.active, "events": h.events,
		"configuration": conf, "sslVerificationRequired": h.sslVerify}
}

type hookBody struct {
	Name, URL               string
	Active                  bool
	Events                  []string
	SSLVerificationRequired bool
	Configuration           struct{ Secret string }
}

func (s *Server) listHooks(w http.ResponseWriter, r *http.Request, user string) {
	s.mu.Lock()
	t := s.adminTarget(w, r, user)
	if t == "" {
		s.mu.Unlock()
		return
	}
	var out []map[string]any
	for _, h := range s.hooks {
		if h.project+"/"+h.repo == t+"/" || h.project+"/"+h.repo == t {
			out = append(out, hookJSON(h))
		}
	}
	s.mu.Unlock()
	page(w, r, out)
}

func (s *Server) createHook(w http.ResponseWriter, r *http.Request, user string) {
	var body hookBody
	if err := readJSON(r, &body); err != nil || body.Name == "" || body.URL == "" {
		writeError(w, http.StatusBadRequest, "name and url are required")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.adminTarget(w, r, user) == "" {
		return
	}
	s.nextHook++
	h := &hook{id: s.nextHook, project: r.PathValue("p"), repo: r.PathValue("r")}
	h.set(body)
	s.hooks = append(s.hooks, h)
	writeJSON(w, http.StatusCreated, hookJSON(h))
}

func (h *hook) set(b hookBody) {
	h.name, h.url, h.active, h.events, h.sslVerify = b.Name, b.URL, b.Active, b.Events, b.SSLVerificationRequired
	if b.Configuration.Secret != "" {
		h.secret = b.Configuration.Secret
	}
}

// hookOf is the request's webhook; it answers and returns nil for none. s.mu
// held.
func (s *Server) hookOf(w http.ResponseWriter, r *http.Request, user string) (int, *hook) {
	if s.adminTarget(w, r, user) == "" {
		return 0, nil
	}
	id, _ := strconv.Atoi(r.PathValue("hid"))
	for i, h := range s.hooks {
		if h.id == id && h.project == r.PathValue("p") && h.repo == r.PathValue("r") {
			return i, h
		}
	}
	writeError(w, http.StatusNotFound, "Webhook "+r.PathValue("hid")+" does not exist.")
	return 0, nil
}

func (s *Server) updateHook(w http.ResponseWriter, r *http.Request, user string) {
	var body hookBody
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, h := s.hookOf(w, r, user); h != nil {
		h.set(body)
		writeJSON(w, http.StatusOK, hookJSON(h))
	}
}

func (s *Server) deleteHook(w http.ResponseWriter, r *http.Request, user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i, h := s.hookOf(w, r, user); h != nil {
		s.hooks = slices.Delete(s.hooks, i, i+1)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) listPerms(w http.ResponseWriter, r *http.Request, user string) {
	s.mu.Lock()
	t := s.adminTarget(w, r, user)
	if t == "" {
		s.mu.Unlock()
		return
	}
	filter := strings.ToLower(r.URL.Query().Get("filter"))
	var names []string
	for name := range s.perms[t] {
		if strings.Contains(strings.ToLower(name), filter) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	var out []map[string]any
	for _, name := range names {
		out = append(out, map[string]any{"user": userJSON(name), "permission": s.perms[t][name]})
	}
	s.mu.Unlock()
	page(w, r, out)
}

func (s *Server) grantPerm(w http.ResponseWriter, r *http.Request, user string) {
	name, perm := r.URL.Query().Get("name"), r.URL.Query().Get("permission")
	if name == "" || perm == "" {
		writeError(w, http.StatusBadRequest, "name and permission are required")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.adminTarget(w, r, user)
	if t == "" {
		return
	}
	if s.perms[t] == nil {
		s.perms[t] = map[string]string{}
	}
	s.perms[t][name] = perm
	w.WriteHeader(http.StatusNoContent)
}

// Grant gives user a permission on a target ("PROJ" or "PROJ/repo")
// without a request.
func (s *Server) Grant(target, user, permission string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.perms[target] == nil {
		s.perms[target] = map[string]string{}
	}
	s.perms[target][user] = permission
}

// --- webhook delivery ---

// pending is one delivery to make once s.mu is released; github selects
// GitHub's headers over Bitbucket's.
type pending struct {
	url, secret, event string
	github             bool
}

// deliveriesFor are the active hooks on rp or its project that take event.
// s.mu held.
func (s *Server) deliveriesFor(rp *repo, event string) []pending {
	var out []pending
	for _, h := range s.hooks {
		if !h.active || h.project != rp.project || (h.repo != "" && h.repo != rp.slug) ||
			!slices.Contains(h.events, event) {
			continue
		}
		out = append(out, pending{url: h.url, secret: h.secret, event: event})
	}
	return out
}

// deliver sends a Bitbucket event to its hooks.
func (s *Server) deliver(ds []pending, payload map[string]any) {
	payload["date"] = time.Now().UTC().Format(time.RFC3339)
	s.send(ds, payload)
}

// send posts payload to each hook, signed with its secret, one after the
// other and before returning: a receiver that calls back in (a reply it
// posts) is served meanwhile, since no lock is held. A failed delivery is
// recorded, never an error of the request that caused it.
func (s *Server) send(ds []pending, payload map[string]any) {
	if len(ds) == 0 {
		return
	}
	body, err := json.Marshal(payload)
	if err != nil {
		s.log.Error("fakes_webhook_encode", logging.Err(err))
		return
	}
	for _, d := range ds {
		status := s.post(d, body)
		s.mu.Lock()
		s.delivered = append(s.delivered, Delivery{URL: d.url, Event: d.event, Status: status})
		s.mu.Unlock()
		s.log.Info("fakes_webhook_delivered", "event", d.event, "url", d.url, "status", status)
	}
}

func (s *Server) post(d pending, body []byte) int {
	req, err := http.NewRequest(http.MethodPost, d.url, bytes.NewReader(body))
	if err != nil {
		return 0
	}
	signature := "X-Hub-Signature"
	if d.github {
		signature = "X-Hub-Signature-256"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-GitHub-Event", d.event)
		req.Header.Set("X-GitHub-Delivery", rand.Text())
	} else {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		req.Header.Set("X-Event-Key", d.event)
	}
	if d.secret != "" {
		mac := hmac.New(sha256.New, []byte(d.secret))
		mac.Write(body)
		req.Header.Set(signature, "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := s.client.Do(req) //nolint:gosec // G704: the URL is one a test or admin registered
	if err != nil {
		return 0
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// Deliveries are the webhook deliveries made so far, oldest first.
func (s *Server) Deliveries() []Delivery {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.delivered)
}
