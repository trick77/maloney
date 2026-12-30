// Package fakes stands in for maloney's two outside systems, from one
// handler: Bitbucket Data Center (the REST endpoints maloney calls, git
// smart HTTP under /scm, signed webhook deliveries) and an OpenAI-compatible
// model gateway (/v1/chat/completions). State is in memory, the
// repositories real bare git repos under Options.Dir, seeded at New. The
// same repositories, PRs and permissions are served through a GitHub REST
// API under /api/v3 too, the project key being the owner.
//
// It is a fixture, not a Bitbucket or a GitHub: no write permission is
// enforced (any known user may push a branch, comment, open or merge a PR),
// only the admin endpoints (webhooks, permissions, collaborators) check for
// admin.
package fakes

import (
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/maloney/internal/gitrepo/gittest"
)

// The fixed demo credentials: token to user.
const (
	BotToken   = "fake-bot"
	AliceToken = "fake-alice"
	AdminToken = "fake-admin"
	BotUser    = "maloney"
	AliceUser  = "alice"
	AdminUser  = "admin"
)

// DefaultTokens are the accounts New knows without Options.Tokens.
var DefaultTokens = map[string]string{BotToken: BotUser, AliceToken: AliceUser, AdminToken: AdminUser}

// Options shape a Server.
type Options struct {
	// Dir holds the bare repositories; seeded repos already there are kept.
	Dir string
	// GitBin is the git binary; "" looks git up on PATH.
	GitBin string
	// PublicURL is the base other processes reach this server at, for the
	// clone links; "" is http://<request host>.
	PublicURL string
	// Tokens maps bearer tokens to user names; nil is DefaultTokens. The
	// user AdminUser is admin everywhere.
	Tokens map[string]string
	// Seeds are the repositories New creates; nil is DefaultSeeds().
	Seeds []Seed
	// Client delivers the webhooks; nil is a client with a 10 s timeout.
	Client *http.Client
	// Log nil is slog.Default().
	Log *slog.Logger
}

// Server is the fake. Its methods are safe for concurrent use.
type Server struct {
	opt    Options
	git    string
	log    *slog.Logger
	client *http.Client

	// mu guards everything below. Never held while delivering a webhook or
	// running git: a delivery's receiver calls back in.
	mu        sync.Mutex
	projects  []*project
	nextRepo  int
	nextHook  int
	nextNote  int
	hooks     []*hook
	perms     map[string]map[string]string // "PROJ" or "PROJ/repo" -> user -> permission
	delivered []Delivery
	blind     bool // SetBlind
	calls     []ModelCall
	requests  []Request

	// The GitHub side's own state: its hooks (numbered with nextHook) and
	// the collaborator invitations not accepted yet.
	ghHooks    []*ghHook
	invites    []*invite
	nextInvite int
	nextReview int

	// gitMu serializes the read-modify-write git sequences (branch create,
	// file commit).
	gitMu sync.Mutex
}

// ModelCall is a call the fake model answered: its response schema's name and
// the files its prompt showed, in order.
type ModelCall struct {
	Schema string
	Files  []string
}

// Request is a request Handler got, whatever it answered.
type Request struct {
	Method, Path, Query string
}

func (r Request) String() string {
	if r.Query == "" {
		return r.Method + " " + r.Path
	}
	return r.Method + " " + r.Path + "?" + r.Query
}

// Writes reports whether the request changes, or asks to change, something on
// the forge: an API call by its method, git by its service, since a fetch is a
// POST as well. A model call writes nothing.
func (r Request) Writes() bool {
	switch {
	case strings.HasPrefix(r.Path, "/scm/"):
		return strings.Contains(r.Path+"?"+r.Query, "git-receive-pack")
	case strings.HasSuffix(r.Path, "/chat/completions"):
		return false
	}
	return r.Method != http.MethodGet && r.Method != http.MethodHead
}

// Requests are the requests served so far, in the order they arrived.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.requests)
}

// record notes every request before h serves it.
func (s *Server) record(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.requests = append(s.requests, Request{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery})
		s.mu.Unlock()
		h.ServeHTTP(w, r)
	})
}

type project struct {
	key   string
	repos []*repo
}

type repo struct {
	id      int
	project string
	slug    string
	dir     string
	public  bool // Seed.Public
	prs     []*pullRequest
}

// New seeds the repositories and returns the fake.
func New(opt Options) (*Server, error) {
	if opt.Dir == "" {
		return nil, errors.New("fakes: Dir is required")
	}
	bin := opt.GitBin
	if bin == "" {
		var err error
		if bin, err = exec.LookPath("git"); err != nil {
			return nil, err
		}
	}
	if opt.Tokens == nil {
		opt.Tokens = DefaultTokens
	}
	if opt.Seeds == nil {
		opt.Seeds = DefaultSeeds()
	}
	client := opt.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	log := opt.Log
	if log == nil {
		log = slog.Default()
	}
	opt.PublicURL = strings.TrimSuffix(opt.PublicURL, "/")
	s := &Server{opt: opt, git: bin, log: log, client: client, perms: map[string]map[string]string{}}
	if err := os.MkdirAll(opt.Dir, 0o750); err != nil {
		return nil, err
	}
	for _, seed := range opt.Seeds {
		if err := s.seed(seed); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Handler serves the Bitbucket REST API, the GitHub one under /api/v3, git
// under /scm and the model gateway.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.restRoutes(mux)
	s.githubRoutes(mux)
	mux.Handle("/scm/", s.gitAuthed(gittest.Backend(s.git, s.opt.Dir, "/scm")))
	mux.HandleFunc("POST /v1/chat/completions", s.chat)
	mux.HandleFunc("POST /chat/completions", s.chat)
	// Seeding is done once New returns: serving means ready.
	httpx.Health(mux, s.log)
	return s.record(mux)
}

// user is the account the request's bearer token belongs to, "" for none.
func (s *Server) user(r *http.Request) string {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return ""
	}
	return s.opt.Tokens[tok]
}

// authed answers 401 to a request without a known token.
func (s *Server) authed(h func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := s.user(r)
		if u == "" {
			writeError(w, http.StatusUnauthorized, "Authentication failed. Please check your credentials and try again.")
			return
		}
		h(w, r, u)
	}
}

// findRepo is the repo, nil if none; s.mu held.
func (s *Server) findRepo(projectKey, slug string) *repo {
	for _, p := range s.projects {
		if p.key != projectKey {
			continue
		}
		for _, r := range p.repos {
			if r.slug == slug {
				return r
			}
		}
	}
	return nil
}

// findProject is the project, nil if none; s.mu held.
func (s *Server) findProject(key string) *project {
	for _, p := range s.projects {
		if p.key == key {
			return p
		}
	}
	return nil
}

// baseURL is this server as the client that sent req reaches it.
func (s *Server) baseURL(req *http.Request) string {
	if s.opt.PublicURL != "" {
		return s.opt.PublicURL
	}
	return "http://" + req.Host
}

// cloneURL is the repo's http clone link as the client that sent req
// reaches it.
func (s *Server) cloneURL(req *http.Request, rp *repo) string {
	return s.baseURL(req) + "/scm/" + strings.ToLower(rp.project) + "/" + rp.slug + ".git"
}
