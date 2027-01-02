package main

import (
	"bytes"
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

// givenKey is the key every run is given.
const givenKey = "given-key-leak"

// instance is a data dir, a team and a gateway to run the evals against.
type instance struct {
	env  map[string]string
	data string
}

// newInstance has gateway answer at a path of its own, and holds every call to
// the given key and to an answer generated anew.
func newInstance(t *testing.T, gateway http.Handler) instance {
	t.Helper()
	srv := httptest.NewServer(http.StripPrefix("/gateway-leak", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+givenKey {
			t.Errorf("a call with %q", got)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read a call: %v", err)
		}
		if !strings.Contains(string(body), `"cache":{"no-cache":true}`) {
			t.Error("a call the gateway may answer from its response cache")
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		gateway.ServeHTTP(w, r)
	})))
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

// run is the command at at with the key on stdin, its two outputs together.
func (i instance) run(t *testing.T, at time.Time, args ...string) (code int, out string) {
	t.Helper()
	return i.runWith(t, givenKey+"\r\nmore-leak\n", at, append([]string{"-key-stdin"}, args...)...)
}

// runWith holds the command to never looking up a key of the instance's, the
// team's or the shared one, and to logging nothing of it.
func (i instance) runWith(t *testing.T, stdin string, at time.Time, args ...string) (code int, out string) {
	t.Helper()
	return i.runOn(t, evals.SelectCases, stdin, at, args...)
}

// runOn is runWith with the cases from selectCases.
func (i instance) runOn(t *testing.T, selectCases func(evals.Set, string) ([]evals.Case, error), stdin string, at time.Time, args ...string) (code int, out string) {
	t.Helper()
	var b, log strings.Builder
	logger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(logger)
	code = runEvalsOn(t.Context(), append([]string{"-team", "slug-leak"}, args...), strings.NewReader(stdin), &b, &b, func(name string) (string, bool) {
		if name == "KEY_LEAK" || name == "LLMWIRE_LITELLM_API_KEY" {
			t.Errorf("%s is looked up", name)
		}
		return lookup(i.env)(name)
	}, func() time.Time { return at }, selectCases)
	i.noLeak(t, "the log", log.String())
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

// A run of the real set says so, and nothing of the instance.
func TestRunEvals_realSet(t *testing.T) {
	i := newInstance(t, fakeGateway(t).Handler())
	selectCases := func(set evals.Set, only string) ([]evals.Case, error) {
		if set != evals.SetReal || only != "" {
			t.Errorf("cases %q of %q are selected", only, set)
		}
		return evals.ReadCases(os.DirFS("../../internal/evals/testdata/real"), "*.json", set)
	}
	code, out := i.runOn(t, selectCases, givenKey, time.Date(2027, 1, 31, 12, 0, 0, 0, time.UTC), "-key-stdin", "-corpus", "real", "-samples", "1")
	// The fake model finds only the SQL it knows.
	if code != 1 || !strings.Contains(out, "real advisories: 1 of 2 (50%) caught") {
		t.Fatalf("exit %d: %s", code, out)
	}
	i.noLeak(t, "the output", out)
	blob, err := os.ReadFile(filepath.Join(i.data, "evals", "2027-01-31-"+evalsModel+"-high.json"))
	if err != nil {
		t.Fatal(err)
	}
	i.noLeak(t, "the result", string(blob))
	version, err := evals.SetVersion(evals.SetReal)
	if err != nil {
		t.Fatal(err)
	}
	var r evals.Report
	if err := json.Unmarshal(blob, &r); err != nil || r.CaseSet() != evals.SetReal || r.Corpus != version {
		t.Errorf("set %q, corpus %q, %v; want real, %q", r.Set, r.Corpus, err, version)
	}
}

// failAfter is the fake gateway for the first n calls, then one that refuses
// the key.
func failAfter(t *testing.T, n int64) http.Handler {
	t.Helper()
	return answerAfter(t, n, http.StatusUnauthorized, `{"error": {"message": "key `+givenKey+` of account-leak refused", "code": "code-leak"}}`)
}

// malformedAfter is the fake gateway for the first n calls, then one whose
// answers are cut off.
func malformedAfter(t *testing.T, n int64) http.Handler {
	t.Helper()
	return answerAfter(t, n, http.StatusOK, `{"id": "leak`)
}

func answerAfter(t *testing.T, n int64, status int, body string) http.Handler {
	t.Helper()
	answer := fakeGateway(t).Handler()
	var calls atomic.Int64
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= n {
			answer.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	})
}

// The team's key can be missing, wrong or no variable at all: the given one is
// asked with, whichever way it comes.
func TestRunEvals_givenKey(t *testing.T) {
	at := time.Date(2027, 1, 31, 12, 0, 0, 0, time.UTC)
	args := []string{"-cases", "control-clean-go", "-samples", "1"}
	for name, change := range map[string]func(t *testing.T, i instance){
		"unset": func(_ *testing.T, i instance) { delete(i.env, "KEY_LEAK") },
		"wrong": func(_ *testing.T, i instance) { i.env["KEY_LEAK"] = "wrong-leak" },
		"no variable's name": func(t *testing.T, i instance) {
			teams := strings.Replace(evalsTeams, "api_key_env: KEY_LEAK", "api_key_env: sk-pasted-leak", 1)
			if err := os.WriteFile(i.env[config.EnvTeamsConfig], []byte(teams), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			i := newInstance(t, fakeGateway(t).Handler())
			change(t, i)
			check := func(way string, code int, out string) {
				t.Helper()
				if code != 0 || !strings.Contains(out, "result: evals/") {
					t.Errorf("%s: exit %d, %s", way, code, out)
				}
				i.noLeak(t, "the output", out)
			}
			code, out := i.run(t, at, args...)
			check("stdin", code, out)
			i.env[config.EnvEvalsLLMKey] = givenKey + "\n"
			code, out = i.runWith(t, "", at, args...)
			check("environment", code, out)
			files := i.files(t)
			if len(files) != 2 {
				t.Errorf("files %v", files)
			}
			for _, f := range files {
				blob, err := os.ReadFile(filepath.Join(i.data, "evals", f))
				if err != nil {
					t.Fatal(err)
				}
				i.noLeak(t, "the result", string(blob))
			}
		})
	}
	t.Run("refused by the gateway", func(t *testing.T) {
		i := newInstance(t, failAfter(t, 0))
		i.env[config.EnvEvalsLLMKey] = givenKey
		code, out := i.runWith(t, "", at, args...)
		if code != 2 || !strings.Contains(out, "status 401, authentication failed") {
			t.Errorf("exit %d, %s", code, out)
		}
		i.noLeak(t, "the output", out)
	})
}

// Exactly one key, or no call: the team's and the shared one are there.
func TestRunEvals_noKey(t *testing.T) {
	for _, tc := range []struct {
		name  string
		env   string // "-" is unset
		stdin string
		args  []string
		want  string
	}{
		{"none", "-", givenKey, nil, "no key given:"},
		{"both", givenKey, givenKey, []string{"-key-stdin"}, "two keys given:"},
		{"empty stdin", "-", "", []string{"-key-stdin"}, "the key on stdin is empty;"},
		{"empty first line", "-", " \n" + givenKey, []string{"-key-stdin"}, "the key on stdin is empty;"},
		{"empty variable", " ", givenKey, nil, "the key in " + config.EnvEvalsLLMKey + " is empty"},
		{"as the flag's value", "-", "", []string{"-key-stdin=" + givenKey}, "an unknown flag, or a flag without a value it takes"},
		{"as an argument", "-", givenKey, []string{"-key-stdin", givenKey}, "nothing but flags"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := noCalls(t)
			// Blank it stays out of env, whose values noLeak looks for.
			run := i
			run.env = maps.Clone(i.env)
			if tc.env != "-" {
				run.env[config.EnvEvalsLLMKey] = tc.env
			}
			var b strings.Builder
			code := runEvals(t.Context(), append([]string{"-team", "slug-leak"}, tc.args...), strings.NewReader(tc.stdin), &b, &b, lookup(run.env), time.Now)
			if code != 2 || !strings.Contains(b.String(), tc.want) {
				t.Errorf("exit %d, %s; want %q", code, b.String(), tc.want)
			}
			i.noLeak(t, "the output", b.String())
		})
	}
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
		// The third scan's redraw is the call too many.
		{"calls", malformedAfter(t, 2), []string{"-cases", "control-clean-go", "-samples", "3", "-parallel", "1", "-max-calls", "3"},
			[]string{"the limit of 3 calls is reached; 3 calls made", "2 of 3 scans answered", "no result stored"}},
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
		{[]string{"-corpus", "slug-leak"}, "-corpus: want invented or real"},
		{[]string{"-corpus", ""}, "-corpus: want invented or real"},
		{[]string{"-samples", "0"}, "must be positive"},
		{[]string{"-samples", "slug-leak"}, "an unknown flag, or a flag without a value it takes"},
		{[]string{"-max-calls", "0"}, "must be positive"},
		{[]string{"-max-calls", "543"}, "the run needs about 544 calls, more when some are made again, over the limit of 543: raise -max-calls or lower -samples"},
		{[]string{"-samples", "10", "-max-calls", "1048"}, "about 1049 calls"},
		{[]string{"-samples", "7"}, "about 746 calls, more when some are made again, over the limit of 600:"},
		// The real set asks for three answers unless told otherwise.
		{[]string{"-corpus", "real", "-max-calls", "433"}, "about 434 calls, more when some are made again, over the limit of 433:"},
		{[]string{"-corpus", "real", "-samples", "5"}, "about 690 calls, more when some are made again, over the limit of 600:"},
		{[]string{"-corpus", "real", "-samples", "0"}, "must be positive"},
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
		{"model not on the gateway", "", map[string]string{"LLMWIRE_LITELLM_MODELS": ""}, "the gateway's settings (LLMWIRE_LITELLM_*) are not valid or lack the team's model"},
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
