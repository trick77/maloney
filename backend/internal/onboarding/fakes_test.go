package onboarding

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/trick77/maloney/internal/bitbucket"
	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/forge"
)

const (
	publicURL  = "https://maloney.test"
	server     = "https://bitbucket.test"
	team       = "platform"
	secret     = "whsec"
	botName    = "maloney-bot"
	webhookURL = publicURL + WebhookPath + team
)

// The real clients must keep satisfying the consumer-side interfaces.
var (
	_ AdminClient = (*bitbucket.Client)(nil)
	_ BotClient   = (*bitbucket.Client)(nil)
)

func statusErr(code int, body string) error {
	return &forge.StatusError{Method: "GET", Path: "/x", Status: code, Body: body}
}

// transportErr stands in for a dial/TLS failure: no status at all.
func transportErr(msg string) error { return errors.New(msg) }

func newTeam(scopes ...config.ProjectScope) *config.Team {
	return &config.Team{
		Slug: team, WebhookSecret: secret, Projects: scopes,
		Forge: config.Forge{BaseURL: server, Username: botName},
	}
}

func whole(key string) config.ProjectScope { return config.ProjectScope{Key: key} }

func repos(key string, rs ...string) config.ProjectScope {
	return config.ProjectScope{Key: key, Repos: rs}
}

// goodHook is a hook that needs no changes, with the given overrides applied.
func goodHook(over map[string]any) map[string]any {
	h := map[string]any{
		"id": float64(7), "name": DefaultWebhookName, "url": webhookURL, "active": true,
		"events":                  []any{"pr:comment:added", "pr:declined", "pr:deleted", "pr:merged"},
		"configuration":           map[string]any{"secret": "x"},
		"sslVerificationRequired": true,
	}
	for k, v := range over {
		h[k] = v
	}
	return h
}

// asHook is a raw hook as a client returns it.
func asHook(raw map[string]any) forge.Hook {
	id, _ := raw["id"].(float64)
	name, _ := raw["name"].(string)
	url, _ := raw["url"].(string)
	return forge.Hook{ID: int(id), Name: name, URL: url, Raw: raw}
}

// hookKey addresses one webhook listing: "PROJ" or "PROJ/repo".
func hookKey(project, repo string) string {
	return Target{Project: project, Repo: repo}.Key()
}

// fakeAdmin answers from canned tables. A missing key is a 404, which is what
// Bitbucket does and what the code must never mistake for "no admin".
type fakeAdmin struct {
	mu sync.Mutex

	hooks    map[string][]map[string]any
	hookErr  map[string]error
	repos    map[string][]string
	reposErr map[string]error

	created []forge.HookSpec
	updated []int
	deleted []string
	grants  []string
	// perms is the bot's effective permission per target, and permErr the
	// failure to read it. A grant writes into perms, so grant-bot behaves
	// the way Bitbucket does: after granting, the bot can write.
	perms   map[string]string
	permErr map[string]error
	// noPerm makes every unset target answer "no permission at all".
	noPerm   bool
	createFn func() (int, error)
	deleteFn func(project, repo string, id int) error
	updateFn func() error

	// inFlight tracks the concurrency of Hooks.
	inFlight, maxInFlight atomic.Int64
	// onList runs inside Hooks, for ordering tests.
	onList func(project, repo string)
}

func (f *fakeAdmin) Hooks(_ context.Context, project, repo string) ([]forge.Hook, error) {
	n := f.inFlight.Add(1)
	for {
		m := f.maxInFlight.Load()
		if n <= m || f.maxInFlight.CompareAndSwap(m, n) {
			break
		}
	}
	defer f.inFlight.Add(-1)
	if f.onList != nil {
		f.onList(project, repo)
	}
	k := hookKey(project, repo)
	f.mu.Lock()
	defer f.mu.Unlock()
	if err, ok := f.hookErr[k]; ok {
		return nil, err
	}
	raw, ok := f.hooks[k]
	if !ok {
		return nil, statusErr(404, "no such target")
	}
	hooks := make([]forge.Hook, len(raw))
	for i, h := range raw {
		hooks[i] = asHook(h)
	}
	return hooks, nil
}

// HookDrift is the real client's: the drift texts below are the ones an
// operator reads.
func (f *fakeAdmin) HookDrift(h forge.Hook, spec forge.HookSpec) []string {
	return (&bitbucket.Client{}).HookDrift(h, spec)
}

func (f *fakeAdmin) CreateHook(_ context.Context, _, _ string, spec forge.HookSpec) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.created = append(f.created, spec)
	if f.createFn != nil {
		return f.createFn()
	}
	return 42, nil
}

func (f *fakeAdmin) UpdateHook(_ context.Context, _, _ string, id int, _ forge.HookSpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.updateFn != nil {
		if err := f.updateFn(); err != nil {
			return err
		}
	}
	f.updated = append(f.updated, id)
	return nil
}

func (f *fakeAdmin) DeleteHook(_ context.Context, project, repo string, id int) error {
	if f.deleteFn != nil {
		if err := f.deleteFn(project, repo, id); err != nil {
			return err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleted = append(f.deleted, fmt.Sprintf("%s#%d", hookKey(project, repo), id))
	return nil
}

func (f *fakeAdmin) GrantWrite(_ context.Context, project, repo, username string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err, ok := f.hookErr["grant:"+hookKey(project, repo)]; ok {
		return "", err
	}
	permission := Target{Project: project, Repo: repo}.BotPermission()
	f.grants = append(f.grants, fmt.Sprintf("%s:%s:%s", hookKey(project, repo), username, permission))
	if f.perms == nil {
		f.perms = map[string]string{}
	}
	f.perms[hookKey(project, repo)] = permission
	return permission, nil
}

// Access answers WRITE unless a test says otherwise, so the flows that are
// not about permissions stay short. A test that cares sets perms (or noPerm)
// explicitly.
func (f *fakeAdmin) Access(_ context.Context, project, repo, _ string) (forge.Access, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := hookKey(project, repo)
	if err, ok := f.permErr[key]; ok {
		return forge.Access{}, err
	}
	label, ok := f.perms[key]
	switch {
	case ok:
	case f.noPerm:
	default:
		label = Target{Project: project, Repo: repo}.BotPermission()
	}
	return forge.Access{CanWrite: bitbucket.UserPermission(label).CanWrite(), Label: label}, nil
}

func (f *fakeAdmin) ListProjectRepos(_ context.Context, project string) ([]forge.Repo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err, ok := f.reposErr[project]; ok {
		return nil, err
	}
	var out []forge.Repo
	for _, s := range f.repos[project] {
		out = append(out, forge.Repo{Slug: s, Project: project})
	}
	return out, nil
}

// fakeBot answers the bot read proof. readable lists the keys it can read;
// everything else fails with err (default 404).
type fakeBot struct {
	readable map[string]bool
	err      error
	// accepted are the targets AcceptAccess was asked for; acceptErr fails it.
	accepted  []string
	acceptErr error
	// onAccept runs for a target accepted, for a forge where that is what
	// gives access.
	onAccept func(key string)
}

func (f *fakeBot) answer(key string) error {
	if f.readable[key] {
		return nil
	}
	if f.err != nil {
		return f.err
	}
	return statusErr(404, "not found")
}

func (f *fakeBot) GetProject(_ context.Context, project string) error {
	return f.answer(project)
}

func (f *fakeBot) RepoInfo(_ context.Context, project, repo string) (forge.Repo, error) {
	return forge.Repo{Slug: repo, Project: project}, f.answer(project + "/" + repo)
}

func (f *fakeBot) BotUsername() string { return botName }

func (f *fakeBot) AcceptAccess(_ context.Context, project, repo string) error {
	f.accepted = append(f.accepted, hookKey(project, repo))
	if f.acceptErr == nil && f.onAccept != nil {
		f.onAccept(hookKey(project, repo))
	}
	return f.acceptErr
}

func botReading(keys ...string) *fakeBot {
	m := map[string]bool{}
	for _, k := range keys {
		m[k] = true
	}
	return &fakeBot{readable: m}
}

// fakeStore is an in-memory ClaimStore: claims per team and server, with
// the store's conflict rule against other teams' claims on the same server.
type fakeStore struct {
	mu      sync.Mutex
	rows    []claimRow
	listErr error
	addErr  error
	purgeN  map[string]int
	purged  []string
	counted []string
	removed []config.ProjectScope
	// unclaims counts the Unclaim calls.
	unclaims int
	// failPurge / failRemove fail Unclaim, failCount CountScans.
	failPurge, failCount, failRemove error
}

type claimRow struct{ team, server, project, repo, by string }

func (f *fakeStore) AddClaims(_ context.Context, teamSlug, srv string, scopes []config.ProjectScope, by string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.addErr != nil {
		return nil, f.addErr
	}
	var add []claimRow
	for _, s := range scopes {
		repos := s.Repos
		if repos == nil {
			repos = []string{""}
		}
		for _, r := range repos {
			for _, row := range f.rows {
				if row.team == teamSlug || row.server != srv || !strings.EqualFold(row.project, s.Key) {
					continue
				}
				if row.repo == "" || r == "" || row.repo == r {
					return nil, &ClaimConflict{Project: s.Key, Repo: r, OtherTeam: row.team}
				}
			}
			add = append(add, claimRow{teamSlug, srv, s.Key, r, by})
		}
	}
	out := []string{}
	for _, a := range add {
		f.rows = append(f.rows, a)
		out = append(out, Target{Project: a.project, Repo: a.repo}.Key())
	}
	return out, nil
}

// Unclaim is all or nothing, as the store's transaction: a failure writes
// nothing. unclaims counts the calls.
func (f *fakeStore) Unclaim(_ context.Context, teamSlug, srv string, scopes []config.ProjectScope,
	purge []Target) ([]string, []int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failRemove != nil {
		return nil, nil, f.failRemove
	}
	if f.failPurge != nil {
		return nil, nil, f.failPurge
	}
	f.unclaims++
	f.removed = append(f.removed, scopes...)
	out := []string{}
	keep := f.rows[:0]
	for _, row := range f.rows {
		drop := false
		for _, s := range scopes {
			if row.team == teamSlug && row.server == srv && strings.EqualFold(row.project, s.Key) &&
				(s.Repos == nil || (len(s.Repos) == 1 && strings.EqualFold(s.Repos[0], row.repo))) {
				drop = true
			}
		}
		if drop {
			out = append(out, Target{Project: row.project, Repo: row.repo}.Key())
		} else {
			keep = append(keep, row)
		}
	}
	f.rows = keep
	counts := make([]int, len(purge))
	for i, t := range purge {
		k := hookKey(t.Project, t.Repo)
		f.purged = append(f.purged, k)
		counts[i] = f.purgeN[k]
	}
	return out, counts, nil
}

func (f *fakeStore) ClaimsOn(_ context.Context, teamSlug, srv string) ([]config.ProjectScope, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listErr != nil {
		return nil, f.listErr
	}
	var scopes []config.ProjectScope
	for _, row := range f.rows {
		if row.team != teamSlug || row.server != srv {
			continue
		}
		s := config.ProjectScope{Key: row.project}
		if row.repo != "" {
			s.Repos = []string{row.repo}
		}
		scopes = Union(scopes, []config.ProjectScope{s})
	}
	return scopes, nil
}

func (f *fakeStore) CountScans(_ context.Context, _, project, repo string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failCount != nil {
		return 0, f.failCount
	}
	k := hookKey(project, repo)
	f.counted = append(f.counted, k)
	return f.purgeN[k], nil
}

// claimed seeds a claim held by teamSlug on the test server.
func (f *fakeStore) claimed(teamSlug, project, repo string) *fakeStore {
	f.rows = append(f.rows, claimRow{teamSlug, server, project, repo, "seed"})
	return f
}

// golden reads a testdata file, dropping the one trailing newline a text
// editor keeps and the renderers never emit.
func golden(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("read golden %s: %v", name, err)
	}
	return strings.TrimSuffix(string(b), "\n")
}
