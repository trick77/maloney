package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const (
	testGitHubToken = "ghp-SECRET-token"
	testLLMKey      = "llm-SECRET-key"
)

// githubEnv is a valid github mode environment with kv set over it.
func githubEnv(kv ...string) map[string]string {
	env := map[string]string{
		EnvMode:        "github",
		EnvGitHubToken: testGitHubToken,
		EnvLLMModel:    "mimo-v2.6-pro",
	}
	for i := 0; i+1 < len(kv); i += 2 {
		env[kv[i]] = kv[i+1]
	}
	return env
}

func writeRepos(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "repos.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadEnvMode(t *testing.T) {
	for _, tc := range []struct {
		env          map[string]string
		mode         Mode
		github       bool
		teams, repos string
	}{
		{nil, ModeBitbucket, false, "teams.yaml", ""},
		{map[string]string{EnvMode: " "}, ModeBitbucket, false, "teams.yaml", ""},
		{map[string]string{EnvMode: "bitbucket"}, ModeBitbucket, false, "teams.yaml", ""},
		{githubEnv(), ModeGitHub, true, "", "repos.yaml"},
		{githubEnv(EnvReposConfig, "/config/repos.yaml"), ModeGitHub, true, "", "/config/repos.yaml"},
	} {
		c, err := LoadEnv(mapLookup(tc.env))
		if err != nil {
			t.Fatalf("%v: %v", tc.env[EnvMode], err)
		}
		if c.Mode != tc.mode || c.GitHubMode() != tc.github || c.TeamsPath != tc.teams || c.ReposPath != tc.repos {
			t.Errorf("%q: mode %q, github %v, teams %q, repos %q", tc.env[EnvMode], c.Mode, c.GitHubMode(), c.TeamsPath, c.ReposPath)
		}
	}
	if (&Config{}).GitHubMode() {
		t.Error("the zero mode is github, want bitbucket")
	}
}

// Each environment reports exactly its faults, one line each, and never a
// secret's value.
func TestLoadEnvModeInvalid(t *testing.T) {
	required := func(name string) string { return name + " is required" }
	bitbucketOnly := EnvTeamsConfig + ": read in bitbucket mode only, and BACKEND_MODE is github; remove it"
	const model = EnvLLMModel + ", " + EnvLLMReasoningEffort + ": "
	type testCase struct {
		name string
		env  map[string]string
		want []string
	}
	cases := []testCase{
		{"unknown mode", map[string]string{EnvMode: "gitlab"}, []string{EnvMode + `: must be github or bitbucket, got "gitlab"`}},
		{"mode in another case", map[string]string{EnvMode: "GitHub"}, []string{EnvMode + `: must be github or bitbucket, got "GitHub"`}},
		// Without a mode no variable is judged by one.
		{"unknown mode beside a bound variable", githubEnv(EnvMode, "gitlab"), []string{EnvMode + ": must be"}},
		{"teams config", githubEnv(EnvTeamsConfig, "teams.yaml"), []string{bitbucketOnly}},
		{"token missing", githubEnv(EnvGitHubToken, ""), []string{required(EnvGitHubToken)}},
		{"model missing", githubEnv(EnvLLMModel, ""), []string{required(EnvLLMModel)}},
		{"fqdn missing beside OIDC", githubEnv(EnvOIDCIssuer, "https://idp.example.com",
			EnvOIDCClientID, "maloney", EnvOIDCClientSecret, testClientSecret),
			[]string{EnvPublicFQDN + ": required by the OIDC login"}},
		{"fqdn invalid", githubEnv(EnvPublicFQDN, "https://x"), []string{EnvPublicFQDN + ": want a bare host name"}},
		{"model unknown", githubEnv(EnvLLMModel, "no-such-model"), []string{model + `model "no-such-model"`}},
		{"model not a chat model", githubEnv(EnvLLMModel, "text-embedding-3-small"), []string{model}},
		{"effort not accepted", githubEnv(EnvLLMReasoningEffort, "turbo"), []string{model + `reasoning_effort "turbo" is not accepted`}},
		{"effort off", githubEnv(EnvLLMReasoningEffort, "none"), []string{model + `reasoning_effort "none" switches reasoning off`}},
		{"comment cap", githubEnv(EnvScanMaxComments, "5"), []string{EnvScanMaxComments + ": read in bitbucket mode only"}},
		{"every fault at once", map[string]string{EnvMode: "github", EnvTeamsConfig: "x", EnvScanMaxCalls: "0"},
			[]string{bitbucketOnly, required(EnvGitHubToken), required(EnvLLMModel), EnvScanMaxCalls + ": "}},
	}
	for _, name := range []string{EnvReposConfig, EnvGitHubToken, EnvLLMModel, EnvLLMAPIKey, EnvLLMReasoningEffort} {
		want := []string{name + ": read in github mode only, and BACKEND_MODE is bitbucket; remove it"}
		cases = append(cases,
			testCase{name + " in bitbucket mode", map[string]string{EnvMode: "bitbucket", name: "x-SECRET-x"}, want},
			testCase{name + " without a mode", map[string]string{name: "x-SECRET-x"}, want})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadEnv(mapLookup(tc.env))
			if err == nil {
				t.Fatal("accepted")
			}
			if got := strings.Split(err.Error(), "\n"); len(got) != len(tc.want) {
				t.Errorf("%d faults, want %d: %q", len(got), len(tc.want), got)
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q, want %q", err, want)
				}
			}
			if strings.Contains(err.Error(), "-SECRET") {
				t.Errorf("error %q quotes a secret", err)
			}
		})
	}
}

// The other mode's variables set to blank, an unfilled .env.example, are no
// fault.
func TestLoadEnvBlankModeBound(t *testing.T) {
	if _, err := LoadEnv(mapLookup(githubEnv(EnvTeamsConfig, " "))); err != nil {
		t.Errorf("github mode: %v", err)
	}
	env := map[string]string{}
	for _, b := range modeBound {
		env[b.name] = " "
	}
	if _, err := LoadEnv(mapLookup(env)); err != nil {
		t.Errorf("bitbucket mode: %v", err)
	}
}

func TestLoadGitHubMode(t *testing.T) {
	repos := writeRepos(t, `
repositories:
  - repo: octo-org/api
  - repo: acme/.github
  - repo: Octo-Org/My.Web-infra
`)
	c, err := Load(mapLookup(githubEnv(EnvReposConfig, repos)))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Teams) != 1 || len(c.Disabled) != 0 || len(c.Held) != 0 {
		t.Fatalf("teams = %v, disabled = %v, held = %v", c.Teams, c.Disabled, c.Held)
	}
	want := &Team{
		Slug: "github",
		Projects: []ProjectScope{
			{Key: "octo-org", Repos: []string{"api", "My.Web-infra"}},
			{Key: "acme", Repos: []string{".github"}},
		},
		Forge:           Forge{Kind: KindGitHub, BaseURL: "https://github.com", Token: testGitHubToken},
		Model:           "mimo-v2.6-pro",
		ReasoningEffort: DefaultReasoningEffort,
		SecurityScan:    true,
		ScanOnly:        true,
	}
	tm := c.Teams[0]
	if !reflect.DeepEqual(tm, want) {
		t.Errorf("team = %+v, want %+v", tm, want)
	}
	if tm.Excluded("My.Web-infra") {
		t.Error("a listed repo is excluded by a default glob")
	}
}

func TestLoadGitHubModeOptions(t *testing.T) {
	c, err := Load(mapLookup(githubEnv(
		EnvReposConfig, writeRepos(t, "repositories: [{repo: octo-org/api}]"),
		EnvLLMAPIKey, testLLMKey, EnvLLMReasoningEffort, "Medium")))
	if err != nil {
		t.Fatal(err)
	}
	if tm := c.Teams[0]; tm.APIKey != testLLMKey || tm.ReasoningEffort != "medium" {
		t.Errorf("team = %+v", tm)
	}
}

// Every fault of the repository list aborts the boot, naming the file.
func TestLoadGitHubModeReposErrors(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"not yaml", "repositories: [", "is not valid YAML"},
		{"empty file", "", "top-level `repositories:`"},
		{"not a mapping", "- a", "top-level `repositories:`"},
		{"list missing", "{}", "top-level `repositories:`"},
		{"list empty", "repositories: []", "`repositories:` must be a non-empty list"},
		{"list blank", "repositories:", "`repositories:` must be a non-empty list"},
		{"unknown top-level key", "repositories: [{repo: o/r}]\nteams: []", "teams: Extra inputs are not permitted"},
		{"entry not a mapping", "repositories: [o/r]", "repositories[0] must be a mapping"},
		{"unknown key", "repositories: [{repo: o/r, public: true}]", "repositories.0.public: Extra inputs are not permitted"},
		{"duplicate key", "repositories:\n  - repo: o/r\n    repo: o/s", "repositories.0.repo: Duplicate key"},
		{"repo missing", "repositories: [{}]", "repositories.0.repo: Field required"},
		{"repo blank", `repositories: [{repo: " "}]`, "repositories.0.repo: Value error, must be non-empty"},
		{"repo not scalar", "repositories: [{repo: [o/r]}]", "repositories.0.repo: Input should be a valid string"},
		{"no slash", "repositories: [{repo: api}]", "repositories.0.repo: Value error, not owner/name"},
		{"two slashes", "repositories: [{repo: o/r/x}]", "repositories.0.repo: Value error, not owner/name"},
		{"url with a token", "repositories: [{repo: 'https://SECRET@github.com/o/r'}]", "repositories.0.repo: Value error, not owner/name"},
		{"owner empty", "repositories: [{repo: /r}]", "is not an owner name"},
		{"owner format", "repositories: [{repo: PAY_2/r}]", "is not an owner name"},
		{"name empty", "repositories: [{repo: o/}]", "is not a repository name"},
		{"name dot-dot", "repositories: [{repo: o/..}]", "is not a repository name"},
		{"name format", "repositories: [{repo: o/a b}]", "is not a repository name"},
		{"duplicate repo", "repositories: [{repo: o/r}, {repo: o/r}]", "repositories.1.repo: Value error, o/r is listed twice"},
		{"duplicate repo in another case", "repositories: [{repo: Octo/Api}, {repo: octo/api}]", "repositories.1.repo: Value error, octo/api is listed twice"},
		{"every fault at once", "repositories: [{repo: api}, {repo: o/..}]", "not owner/name; repositories.1.repo: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeRepos(t, tc.body)
			_, err := Load(mapLookup(githubEnv(EnvReposConfig, path)))
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "repos file "+path) {
				t.Errorf("error %q, want %q and the file", err, tc.want)
			}
			if strings.Contains(err.Error(), "SECRET") {
				t.Errorf("error %q quotes a secret", err)
			}
		})
	}
}

func TestLoadGitHubModeReposUnreadable(t *testing.T) {
	dir := t.TempDir()
	for path, want := range map[string]string{
		filepath.Join(dir, "nope.yaml"): "not found: set " + EnvReposConfig,
		dir:                             "cannot be read",
	} {
		_, err := Load(mapLookup(githubEnv(EnvReposConfig, path)))
		if err == nil || !strings.Contains(err.Error(), "repos file "+path+" "+want) {
			t.Errorf("err = %v, want %q", err, want)
		}
	}
}
