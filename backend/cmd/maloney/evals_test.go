package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trick77/ship/kit/version"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/evals"
	"github.com/trick77/maloney/internal/fakes"
	"github.com/trick77/maloney/internal/gitrepo/gittest"
)

func TestMain(m *testing.M) {
	gittest.Isolate()
	os.Exit(m.Run())
}

const evalsModel = "mimo-v2.6-pro"

// evalsTeams names everything about a team that its result must not.
const evalsTeams = `teams:
  - slug: slug-leak
    projects: [{key: PROJLEAK, repos: [repo-leak]}]
    bitbucket: {url: https://forge-leak.example.com, token_env: FORGE_LEAK, username: user-leak}
    webhook_secret_env: HOOK_LEAK
    api_key_env: KEY_LEAK
    model: ` + evalsModel + `
  - slug: locked-leak
    projects: [{key: LOCKLEAK}]
    bitbucket: {url: https://forge-leak.example.com, token_env: UNSET_LEAK, username: user-leak}
    webhook_secret_env: HOOK_LEAK
    model: ` + evalsModel + `
`

// instance is a data dir, a team and a gateway to run the evals against.
type instance struct {
	env  map[string]string
	data string
}

// newInstance has gateway answer at a path of its own.
func newInstance(t *testing.T, gateway http.Handler) instance {
	t.Helper()
	srv := httptest.NewServer(http.StripPrefix("/gateway-leak", gateway))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	teams := filepath.Join(dir, "teams-leak.yaml")
	if err := os.WriteFile(teams, []byte(evalsTeams), 0o600); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(dir, "data-leak")
	return instance{data: data, env: map[string]string{
		config.EnvAdminToken:       adminToken,
		config.EnvDataDir:          data,
		config.EnvTeamsConfig:      teams,
		config.EnvPublicFQDN:       "fqdn-leak.example.com",
		"FORGE_LEAK":               "forge-token-leak",
		"HOOK_LEAK":                "hook-secret-leak",
		"KEY_LEAK":                 "team-key-leak",
		"LLMWIRE_LITELLM_BASE_URL": srv.URL + "/gateway-leak/v1",
		"LLMWIRE_LITELLM_MODELS":   evalsModel + "=alias-leak",
		"LLMWIRE_LITELLM_API_KEY":  "shared-key-leak",
	}}
}

func fakeGateway(t *testing.T) *fakes.Server {
	t.Helper()
	f, err := fakes.New(fakes.Options{Dir: t.TempDir(), GitBin: gittest.Bin(t), Seeds: []fakes.Seed{}, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// run is the command at at, its two outputs together.
func (i instance) run(t *testing.T, at time.Time, args ...string) (code int, out string) {
	t.Helper()
	var b strings.Builder
	code = runEvals(t.Context(), append([]string{"-team", "slug-leak"}, args...), &b, &b, lookup(i.env), func() time.Time { return at })
	return code, b.String()
}

// noLeak holds text to naming nothing of the instance: no value of its
// environment, nor what is in its teams file.
func (i instance) noLeak(t *testing.T, what, text string) {
	t.Helper()
	for name, v := range i.env {
		if strings.Contains(text, v) {
			t.Errorf("%s holds the value of %s", what, name)
		}
	}
	if at := strings.Index(strings.ToLower(text), "leak"); at >= 0 {
		t.Errorf("%s names the instance: …%s…", what, text[max(0, at-40):min(len(text), at+40)])
	}
}

func (i instance) files(t *testing.T) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(i.data, "evals"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// Two whole runs of a day in the configured zone, each a file of its own that
// tells nothing of the instance; the database is never made.
func TestRunEvals(t *testing.T) {
	i := newInstance(t, fakeGateway(t).Handler())
	at := time.Date(2027, 1, 31, 23, 30, 0, 0, time.UTC).In(time.FixedZone("CET", 3600))
	for n, name := range []string{"2027-02-01-" + evalsModel + "-high.json", "2027-02-01-" + evalsModel + "-high-2.json"} {
		code, out := i.run(t, at, "-samples", "2")
		// The fake model finds only the SQL it knows.
		if code != 1 || !strings.Contains(out, "seeded caught") || !strings.Contains(out, "result: evals/"+name) {
			t.Fatalf("exit %d: %s", code, out)
		}
		i.noLeak(t, "the output", out)
		if got := i.files(t); len(got) != n+1 {
			t.Errorf("files %v after run %d", got, n+1)
		}
		path := filepath.Join(i.data, "evals", name)
		blob, err := os.ReadFile(path) //nolint:gosec // G304: the test's own temp file
		if err != nil {
			t.Fatal(err)
		}
		i.noLeak(t, "the result", string(blob))
		var r evals.Report
		if err := json.Unmarshal(blob, &r); err != nil {
			t.Fatal(err)
		}
		corpus, _ := evals.CorpusVersion()
		prompts, _ := evals.PromptsVersion()
		if r.Model != evalsModel || r.Effort != "high" || r.Version != version.String() || r.Corpus != corpus || r.Prompts != prompts ||
			r.Samples != 2 || r.Pad != nil || r.Totals.Caught == 0 {
			t.Errorf("result %+v", r)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm()&0o027 != 0 {
			t.Errorf("mode %v, %v", info.Mode(), err)
		}
	}
	if ents, err := os.ReadDir(i.data); err != nil || len(ents) != 1 {
		t.Errorf("the data dir holds %v, %v; want evals alone", ents, err)
	}
}

// failAfter is the fake gateway for the first n calls, then one that refuses
// the key.
func failAfter(t *testing.T, n int64) http.Handler {
	t.Helper()
	answer := fakeGateway(t).Handler()
	var calls atomic.Int64
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= n {
			answer.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error": {"message": "key team-key-leak of account-leak refused", "code": "code-leak"}}`)
	})
}

// A run that is cut short, or that too few scans answered, exits 2 without a
// file.
func TestRunEvals_noResult(t *testing.T) {
	refuse := failAfter(t, 0)
	for _, tc := range []struct {
		name    string
		gateway http.Handler // nil is the fake one
		args    []string
		want    []string
	}{
		{"calls", nil, []string{"-samples", "1", "-max-calls", "35"}, []string{"the limit of 35 calls is reached; 35 calls made", " of 30 scans answered", "no result stored"}},
		{"dollars without a price", nil, []string{"-max-usd", "2.50"}, []string{"without a price", "no result stored"}},
		{"time", nil, []string{"-timeout", "1ns"}, []string{"the time of -timeout 1ns is over; 0 calls made", "no result stored"}},
		{"refused key", refuse, []string{"-cases", "go-search-sqli"}, []string{"status 401, authentication failed", "0 of 5 scans answered; a run is kept from 5; no result stored"}},
		{"most calls failed", failAfter(t, 4), []string{"-cases", "control-clean-go", "-samples", "10", "-parallel", "1"},
			[]string{"status 401, authentication failed", "4 of 10 scans answered; the rates are over those alone", "4 of 10 scans answered; a run is kept from 9; no result stored"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.gateway == nil {
				tc.gateway = fakeGateway(t).Handler()
			}
			i := newInstance(t, tc.gateway)
			code, out := i.run(t, time.Now(), tc.args...)
			if code != 2 {
				t.Errorf("exit %d", code)
			}
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("the output lacks %q: %s", want, out)
				}
			}
			i.noLeak(t, "the output", out)
			if got := i.files(t); len(got) != 0 {
				t.Errorf("files %v", got)
			}
		})
	}
}

// noCalls is an instance whose gateway must not be asked.
func noCalls(t *testing.T) instance {
	t.Helper()
	return newInstance(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("a call was made") }))
}

// refused holds a run to exit 2 with want, naming nothing of the instance or
// of what was typed.
func (i instance) refused(t *testing.T, want string, args ...string) {
	t.Helper()
	code, out := i.run(t, time.Now(), args...)
	if code != 2 || !strings.Contains(out, want) {
		t.Errorf("%v: exit %d, %s; want %q", args, code, out, want)
	}
	i.noLeak(t, "the output", out)
}

// What can be refused is refused before the first call.
func TestRunEvals_refused(t *testing.T) {
	i := noCalls(t)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"-team", ""}, "-team is required"},
		{[]string{"-team", "nope-leak"}, "-team: no such team;"},
		{[]string{"-team", "locked-leak"}, "-team: the team is disabled;"},
		{[]string{"slug-leak"}, "nothing but flags"},
		{[]string{"-cases", "go-search-sqli,slug-leak"}, "-cases: name 2 of 2 is no case of the corpus"},
		{[]string{"-samples", "0"}, "must be positive"},
		{[]string{"-samples", "slug-leak"}, "an unknown flag, or a flag without a value it takes"},
		{[]string{"-max-calls", "0"}, "must be positive"},
		{[]string{"-max-calls", "149"}, "the scans alone are 150 calls"},
		{[]string{"-max-usd", "slug-leak"}, "want a positive amount"},
		{[]string{"-slug-leak"}, "an unknown flag, or a flag without a value it takes"},
		{[]string{"-team"}, "an unknown flag, or a flag without a value it takes"},
	} {
		i.refused(t, tc.want, tc.args...)
	}
	// A data dir that takes no file: the run would be paid for and lost.
	if err := os.WriteFile(i.data, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	i.refused(t, "no result could be stored in evals/ under the data directory: mkdir: not a directory")
}

// A configuration that does not load is told by its kind.
func TestRunEvals_badConfig(t *testing.T) {
	const env, file = "an environment variable of the instance is not valid;", "the teams file is missing or not valid;"
	for _, tc := range []struct {
		name  string
		teams string            // "" is evalsTeams
		env   map[string]string // over the instance's
		want  string
	}{
		{"bad value", "", map[string]string{config.EnvPublicFQDN: "https://fqdn-leak.example.com/leak"}, env},
		{"bad path", "", map[string]string{config.EnvGitCAFile: "/ca-leak.pem"}, env},
		{"no teams file", "", map[string]string{config.EnvTeamsConfig: "/teams-leak/none.yaml"}, file},
		{"not YAML", "teams: [slug-leak", nil, file},
		{"duplicate slug", evalsTeams + strings.TrimPrefix(evalsTeams, "teams:\n"), nil, file},
		{"two teams claiming one repo", evalsTeams + strings.ReplaceAll(strings.TrimPrefix(evalsTeams, "teams:\n"), "slug: ", "slug: other-"), nil, file},
		{"model not on the gateway", "", map[string]string{"LLMWIRE_LITELLM_MODELS": ""}, "-team: the team is disabled;"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := noCalls(t)
			if tc.teams != "" {
				if err := os.WriteFile(i.env[config.EnvTeamsConfig], []byte(tc.teams), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			maps.Copy(i.env, tc.env)
			maps.DeleteFunc(i.env, func(_, v string) bool { return v == "" }) // which any text holds
			i.refused(t, tc.want)
		})
	}
}
