package config

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// mapLookup is an environment of m, the required admin token beside it unless
// m names it.
func mapLookup(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		if !ok && k == EnvAdminToken {
			return testAdminToken, true
		}
		return v, ok
	}
}

func TestLoadEnvDefaults(t *testing.T) {
	c, err := LoadEnv(mapLookup(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != ":8080" || c.DataDir != "/data" || c.TeamsPath != "teams.yaml" || c.LogLevel != "info" {
		t.Errorf("defaults = %q %q %q %q", c.Addr, c.DataDir, c.TeamsPath, c.LogLevel)
	}
	want := Scan{DayStartHour: 2, DayStartMinute: 0, MaxCallsPerDay: 3, MaxReposPerDay: 1, MaxNanoUSDPerDay: 3_000_000_000,
		MaxChunksPerRepo: 10, MaxCommentsPerPR: 10, ChunkTokens: 150000, RescanAfterDays: 90, CloneMaxBytes: 2147483648}
	if c.Scan != want {
		t.Errorf("scan = %+v, want %+v", c.Scan, want)
	}
	if got := c.DBPath(); got != filepath.Join("/data", "maloney.db") {
		t.Errorf("DBPath = %q", got)
	}
}

func TestLoadEnvValues(t *testing.T) {
	c, err := LoadEnv(mapLookup(map[string]string{
		EnvAddr:            "127.0.0.1:9000",
		EnvLogLevel:        "debug",
		EnvDataDir:         "/srv/maloney",
		EnvTeamsConfig:     "/etc/maloney/teams.yaml",
		EnvScanDayStart:    "23:59",
		EnvScanMaxCalls:    "10",
		EnvScanMaxRepos:    "4",
		EnvScanMaxUSD:      "2.50",
		EnvScanMaxChunks:   "25",
		EnvScanMaxComments: "3",
		EnvScanChunkTokens: "50000",
		EnvScanRescanAfter: "30",
		EnvCloneMaxBytes:   "1048576",
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := Scan{DayStartHour: 23, DayStartMinute: 59, MaxCallsPerDay: 10, MaxReposPerDay: 4, MaxNanoUSDPerDay: 2_500_000_000,
		MaxChunksPerRepo: 25, MaxCommentsPerPR: 3, ChunkTokens: 50000, RescanAfterDays: 30, CloneMaxBytes: 1048576}
	if c.Scan != want {
		t.Errorf("scan = %+v, want %+v", c.Scan, want)
	}
	if c.Addr != "127.0.0.1:9000" || c.DataDir != "/srv/maloney" || c.TeamsPath != "/etc/maloney/teams.yaml" ||
		c.LogLevel != "debug" {
		t.Errorf("config = %+v", c)
	}
}

// The public host name is optional; set, the public URL is https on it.
func TestLoadEnvPublicFQDN(t *testing.T) {
	for _, tc := range []struct{ value, want string }{
		{"", ""},
		{"maloney.example.com", "https://maloney.example.com"},
		{"Maloney.Example.COM", "https://maloney.example.com"},
		{"maloney", "https://maloney"},
	} {
		c, err := LoadEnv(mapLookup(map[string]string{EnvPublicFQDN: tc.value}))
		if err != nil {
			t.Fatalf("%q: %v", tc.value, err)
		}
		if c.PublicURL != tc.want {
			t.Errorf("%q: PublicURL = %q, want %q", tc.value, c.PublicURL, tc.want)
		}
	}
}

// Every invalid value aborts and the error names the variable.
func TestLoadEnvInvalid(t *testing.T) {
	for _, tc := range []struct{ name, value string }{
		{EnvAddr, "8080"},
		{EnvLogLevel, "loud"},
		{EnvScanDayStart, "2:00"},
		{EnvScanDayStart, "24:00"},
		{EnvScanDayStart, "02:60"},
		{EnvScanDayStart, "2am"},
		{EnvScanDayStart, " "},
		{EnvScanMaxCalls, "0"},
		{EnvScanMaxCalls, "-1"},
		{EnvScanMaxCalls, "three"},
		{EnvScanMaxRepos, "0"},
		{EnvScanMaxRepos, "-1"},
		{EnvScanMaxRepos, "one"},
		{EnvScanMaxUSD, "0"},
		{EnvScanMaxUSD, "0.00"},
		{EnvScanMaxUSD, "-1"},
		{EnvScanMaxUSD, "+1"},
		{EnvScanMaxUSD, "1e3"},
		{EnvScanMaxUSD, "abc"},
		{EnvScanMaxUSD, "1."},
		{EnvScanMaxUSD, ".5"},
		{EnvScanMaxUSD, "1,50"},
		{EnvScanMaxUSD, "$3"},
		{EnvScanMaxUSD, "0.0000000001"},
		{EnvScanMaxUSD, "99999999999999999999"},
		{EnvScanMaxUSD, "9223372037"},
		{EnvScanMaxChunks, "0"},
		{EnvScanMaxChunks, "-3"},
		{EnvScanMaxChunks, "ten"},
		{EnvScanMaxComments, "0"},
		{EnvScanMaxComments, "-2"},
		{EnvScanMaxComments, "ten"},
		{EnvScanChunkTokens, "0"},
		{EnvScanChunkTokens, "1.5"},
		{EnvScanRescanAfter, "0"},
		{EnvScanRescanAfter, "-1"},
		{EnvScanRescanAfter, "90d"},
		{EnvCloneMaxBytes, "0"},
		{EnvCloneMaxBytes, "2GiB"},
		{EnvPublicFQDN, "https://maloney.example.com"},
		{EnvPublicFQDN, "maloney.example.com:8443"},
		{EnvPublicFQDN, "maloney.example.com/sub"},
		{EnvPublicFQDN, "maloney.example.com."},
		{EnvPublicFQDN, "user:pw@maloney.example.com"},
		{EnvPublicFQDN, "maloney.example.com?x=1"},
		{EnvPublicFQDN, "-maloney.example.com"},
		{EnvPublicFQDN, "maloney..example.com"},
	} {
		t.Run(tc.name+"="+tc.value, func(t *testing.T) {
			_, err := LoadEnv(mapLookup(map[string]string{tc.name: tc.value}))
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tc.name) {
				t.Errorf("error %q does not name %s", err, tc.name)
			}
		})
	}
}

// A dollar amount parses exactly into nano USD, up to nine decimals.
func TestParseNanoUSD(t *testing.T) {
	for in, want := range map[string]int64{
		"3":            3_000_000_000,
		"2.50":         2_500_000_000,
		"0.75":         750_000_000,
		"0.1":          100_000_000,
		"0.000000001":  1,
		"12.345678901": 12_345_678_901,
		"007":          7_000_000_000,
		"9223372035":   9_223_372_035_000_000_000,
	} {
		got, ok := parseNanoUSD(in)
		if !ok || got != want {
			t.Errorf("parseNanoUSD(%q) = %d, %v; want %d", in, got, ok, want)
		}
	}
}

func TestLoadEnvGitCAFile(t *testing.T) {
	c, err := LoadEnv(mapLookup(nil))
	if err != nil || c.GitCAFile != "" {
		t.Fatalf("unset: GitCAFile = %q, err = %v; want empty", c.GitCAFile, err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, []byte("pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = LoadEnv(mapLookup(map[string]string{EnvGitCAFile: ca}))
	if err != nil || c.GitCAFile != ca {
		t.Fatalf("set: GitCAFile = %q, err = %v; want %q", c.GitCAFile, err, ca)
	}
}

// A CA file that git could not read aborts the boot, naming the variable.
func TestLoadEnvGitCAFileInvalid(t *testing.T) {
	dir := t.TempDir()
	unreadable := filepath.Join(dir, "unreadable.pem")
	if err := os.WriteFile(unreadable, []byte("pem"), 0o000); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"missing":   filepath.Join(dir, "nope.pem"),
		"directory": dir,
	}
	// root reads a 0o000 file all the same.
	if os.Geteuid() != 0 {
		cases["unreadable"] = unreadable
	}
	for name, path := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := LoadEnv(mapLookup(map[string]string{EnvGitCAFile: path}))
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), EnvGitCAFile) {
				t.Errorf("error %q does not name %s", err, EnvGitCAFile)
			}
		})
	}
}

const (
	testClientSecret = "client-SECRET-value"
	testAdminToken   = "admin-token-SECRET-0123456789abc" // 32 bytes
)

// oidcEnv is a valid oidc environment with kv set over it.
func oidcEnv(kv ...string) map[string]string {
	env := map[string]string{
		EnvPublicFQDN:       "maloney.example.com",
		EnvOIDCIssuer:       "https://idp.example.com/realms/dev/",
		EnvOIDCClientID:     "maloney",
		EnvOIDCClientSecret: testClientSecret,
	}
	for i := 0; i+1 < len(kv); i += 2 {
		env[kv[i]] = kv[i+1]
	}
	return env
}

// Without OIDC the admin token is the only login; blank OIDC variables, an
// unfilled .env.example, are no fault.
func TestLoadEnvAdminTokenOnly(t *testing.T) {
	longest := strings.Repeat("x", MaxAdminTokenBytes)
	for name, tc := range map[string]struct {
		env   map[string]string
		token string
	}{
		"unset":   {nil, testAdminToken},
		"blank":   {map[string]string{EnvOIDCIssuer: "", EnvOIDCClientID: " ", EnvOIDCClientSecret: ""}, testAdminToken},
		"longest": {map[string]string{EnvAdminToken: longest}, longest},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := LoadEnv(mapLookup(tc.env))
			if err != nil {
				t.Fatal(err)
			}
			if c.OIDCEnabled() || c.OIDCIssuer != "" || c.OIDCClientID != "" || c.OIDCClientSecret != "" {
				t.Errorf("OIDC on: issuer = %q, client = %q", c.OIDCIssuer, c.OIDCClientID)
			}
			if c.AdminToken != tc.token {
				t.Errorf("admin token of %d bytes, want the %d set", len(c.AdminToken), len(tc.token))
			}
		})
	}
}

func TestLoadEnvOIDC(t *testing.T) {
	c, err := LoadEnv(mapLookup(oidcEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if !c.OIDCEnabled() || c.OIDCIssuer != "https://idp.example.com/realms/dev/" || c.OIDCClientID != "maloney" ||
		c.OIDCClientSecret != testClientSecret || c.AdminToken != testAdminToken {
		t.Errorf("OIDC on = %v, issuer = %q, client = %q, admin token of %d bytes",
			c.OIDCEnabled(), c.OIDCIssuer, c.OIDCClientID, len(c.AdminToken))
	}
	if got := c.OIDCRedirectURL(); got != "https://maloney.example.com/auth/callback" {
		t.Errorf("OIDCRedirectURL = %q", got)
	}
}

// Each environment reports exactly its faults, one line each, and never a
// secret's value.
func TestLoadEnvAuthInvalid(t *testing.T) {
	missing := func(name string) string { return name + ": required, the other OIDC variables are set" }
	const badIssuer = EnvOIDCIssuer + ": must be an absolute https URL"
	const noFQDN = EnvPublicFQDN + ": required by the OIDC login"
	const noToken = EnvAdminToken + " is required"
	for _, tc := range []struct {
		name string
		env  map[string]string
		want []string
	}{
		{"admin token missing", map[string]string{EnvAdminToken: ""}, []string{noToken}},
		{"admin token blank", map[string]string{EnvAdminToken: "  "}, []string{noToken}},
		{"admin token missing beside OIDC", oidcEnv(EnvAdminToken, ""), []string{noToken}},
		{"admin token short", map[string]string{EnvAdminToken: testAdminToken[:31]},
			[]string{EnvAdminToken + ": must be at least 32 bytes"}},
		{"admin token long", map[string]string{EnvAdminToken: strings.Repeat("SECRET-x", 256) + "x"},
			[]string{EnvAdminToken + ": must be at most 2048 bytes"}},
		{"issuer missing", oidcEnv(EnvOIDCIssuer, ""), []string{missing(EnvOIDCIssuer)}},
		{"client id missing", oidcEnv(EnvOIDCClientID, " "), []string{missing(EnvOIDCClientID)}},
		{"client secret missing", oidcEnv(EnvOIDCClientSecret, ""), []string{missing(EnvOIDCClientSecret)}},
		{"fqdn missing", oidcEnv(EnvPublicFQDN, ""), []string{noFQDN}},
		{"fqdn invalid", oidcEnv(EnvPublicFQDN, "https://x"), []string{EnvPublicFQDN + ": want a bare host name"}},
		{"issuer http", oidcEnv(EnvOIDCIssuer, "http://idp.example.com"), []string{badIssuer}},
		{"issuer no scheme", oidcEnv(EnvOIDCIssuer, "idp.example.com"), []string{badIssuer}},
		{"issuer no host", oidcEnv(EnvOIDCIssuer, "https:///realms/dev"), []string{badIssuer}},
		{"issuer port only", oidcEnv(EnvOIDCIssuer, "https://:443"), []string{badIssuer}},
		{"issuer slash", oidcEnv(EnvOIDCIssuer, "/"), []string{badIssuer}},
		{"issuer holds the secret", oidcEnv(EnvOIDCIssuer, testClientSecret), []string{badIssuer}},
		{"issuer alone", map[string]string{EnvOIDCIssuer: "https://idp.example.com"},
			[]string{missing(EnvOIDCClientID), missing(EnvOIDCClientSecret), noFQDN}},
		{"client secret alone", map[string]string{EnvOIDCClientSecret: testClientSecret},
			[]string{missing(EnvOIDCIssuer), missing(EnvOIDCClientID), noFQDN}},
	} {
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
			if strings.Contains(err.Error(), "SECRET-") {
				t.Errorf("error %q quotes a secret", err)
			}
		})
	}
}

// All faults at once, not one per restart.
func TestLoadEnvReportsEveryFault(t *testing.T) {
	_, err := LoadEnv(mapLookup(map[string]string{EnvScanMaxCalls: "0", EnvScanDayStart: "x"}))
	if err == nil {
		t.Fatal("accepted")
	}
	for _, name := range []string{EnvScanMaxCalls, EnvScanDayStart} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("error %q does not name %s", err, name)
		}
	}
}

const validTeams = `
teams:
  - slug: payments
    projects:
      - key: PAY
      - key: CORE
        repos: [ledger, " billing "]
    exclude_repos: ["*-infra"]
    bitbucket:
      url: https://bitbucket.example.com/
      token_env: PAYMENTS_BB_TOKEN
      username: maloney
    webhook_secret_env: PAYMENTS_HOOK
    model: mimo-v2.6-pro
    api_key_env: PAYMENTS_LLM_KEY
    reasoning_effort: Medium
    language: en
    security_scan: true
  - slug: web
    projects:
      - key: WEB
    bitbucket:
      url: https://bitbucket.example.com
      token_env: WEB_BB_TOKEN
      username: web-bot
    webhook_secret_env: WEB_HOOK
    model: mimo-v2.6-pro
`

var validEnv = map[string]string{
	"PAYMENTS_BB_TOKEN": "t1",
	"PAYMENTS_HOOK":     "h1",
	"PAYMENTS_LLM_KEY":  "k1",
	"WEB_BB_TOKEN":      "t2",
	"WEB_HOOK":          "h2",
}

func writeTeams(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "teams.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad(t *testing.T) {
	env := map[string]string{EnvTeamsConfig: writeTeams(t, validTeams)}
	for k, v := range validEnv {
		env[k] = v
	}
	c, err := Load(mapLookup(env))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Teams) != 2 || len(c.Disabled) != 0 {
		t.Fatalf("teams = %d, disabled = %v", len(c.Teams), c.Disabled)
	}
	p := c.Teams[0]
	if p.Slug != "payments" || p.Model != "mimo-v2.6-pro" || p.Language != EN || !p.SecurityScan ||
		p.WebhookSecret != "h1" || p.APIKey != "k1" || p.ReasoningEffort != "medium" {
		t.Errorf("payments = %+v", p)
	}
	if p.Forge != (Forge{Kind: KindBitbucket, BaseURL: "https://bitbucket.example.com", Token: "t1", Username: "maloney"}) {
		t.Errorf("forge = %+v", p.Forge)
	}
	if len(p.Projects) != 2 || p.Projects[0].Key != "PAY" || p.Projects[0].Repos != nil ||
		strings.Join(p.Projects[1].Repos, ",") != "ledger,billing" {
		t.Errorf("projects = %+v", p.Projects)
	}
	if strings.Join(p.ExcludeRepos, ",") != "*-infra" {
		t.Errorf("exclude_repos = %v", p.ExcludeRepos)
	}
	w := c.Teams[1]
	if w.Language != DefaultLang || w.SecurityScan || strings.Join(w.ExcludeRepos, ",") != "*-infra,*_infra" ||
		w.APIKey != "" || w.ReasoningEffort != DefaultReasoningEffort {
		t.Errorf("web defaults = %+v", w)
	}
}

// The example file loads as it stands, once its variables are set.
func TestExcluded(t *testing.T) {
	def := &Team{ExcludeRepos: DefaultExcludeRepos()}
	for slug, want := range map[string]bool{
		"shop-infra": true, "shop_infra": true, "Shop-INFRA": true, "infra": false,
		"infra-tools": false, "shop-infrastructure": false, "shop": false,
	} {
		if got := def.Excluded(slug); got != want {
			t.Errorf("default Excluded(%q) = %v, want %v", slug, got, want)
		}
	}
	if (&Team{ExcludeRepos: []string{}}).Excluded("shop-infra") {
		t.Error("an empty list excludes nothing")
	}
	own := &Team{ExcludeRepos: []string{"Legacy-*"}}
	if !own.Excluded("legacy-api") || own.Excluded("shop-infra") {
		t.Error("an own list replaces the default and matches without case")
	}
}

func TestExcludeReposEmptyList(t *testing.T) {
	body := strings.Replace(validTeams, `exclude_repos: ["*-infra"]`, "exclude_repos: []", 1)
	env := map[string]string{EnvTeamsConfig: writeTeams(t, body)}
	for k, v := range validEnv {
		env[k] = v
	}
	c, err := Load(mapLookup(env))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Teams[0].ExcludeRepos; got == nil || len(got) != 0 {
		t.Errorf("exclude_repos = %v, want an empty list", got)
	}
}

func TestTeamsExample(t *testing.T) {
	teams, disabled, err := LoadTeams(filepath.Join("..", "..", "..", "teams.example.yaml"), mapLookup(map[string]string{
		"PAYMENTS_BITBUCKET_TOKEN": "t", "PAYMENTS_WEBHOOK_SECRET": "h", "PAYMENTS_LLM_KEY": "k",
	}))
	if err != nil || len(teams) != 1 || len(disabled) != 0 {
		t.Fatalf("teams = %v, disabled = %v, err = %v", teams, disabled, err)
	}
	if teams[0].APIKey != "k" || teams[0].ReasoningEffort != "high" {
		t.Errorf("team = %+v", teams[0])
	}
}

// The example's commented GitHub team loads once uncommented.
func TestTeamsExampleGitHub(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "teams.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	body := strings.NewReplacer("\n  #- ", "\n  - ", "\n  #  ", "\n    ").Replace(string(raw))
	teams, disabled, err := LoadTeams(writeTeams(t, body), mapLookup(map[string]string{
		"PAYMENTS_BITBUCKET_TOKEN": "t", "PAYMENTS_WEBHOOK_SECRET": "h", "PAYMENTS_LLM_KEY": "k",
		"STOREFRONT_GITHUB_TOKEN": "t", "STOREFRONT_WEBHOOK_SECRET": "h",
	}))
	if err != nil || len(teams) != 2 || len(disabled) != 0 {
		t.Fatalf("teams = %v, disabled = %v, err = %v", teams, disabled, err)
	}
	if teams[1].Slug != "storefront" || teams[1].Forge.Kind != KindGitHub {
		t.Errorf("team = %+v", teams[1])
	}
}

func TestLoadStopsOnEnvFault(t *testing.T) {
	if _, err := Load(mapLookup(map[string]string{EnvScanMaxCalls: "0"})); err == nil {
		t.Error("accepted")
	}
}

// File-level faults abort startup.
func TestLoadTeamsFileErrors(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"not yaml", "teams: [", "not valid YAML"},
		{"not a mapping", "- a", "top-level `teams:`"},
		{"no teams key", "other: 1", "Extra inputs"},
		{"teams missing", "{}", "top-level `teams:`"},
		{"teams empty", "teams: []", "non-empty list"},
		{"teams not a list", "teams: x", "non-empty list"},
		{"item not a mapping", "teams: [x]", "teams[0] must be a mapping"},
		{"duplicate slug", "teams:\n  - slug: a\n  - slug: a\n", "duplicate slug"},
		{"overlap whole project", overlapTeams("", ""), "both claim project PAY"},
		{"overlap project and repo", overlapTeams("", "[r1]"), "both claim project PAY"},
		{"overlap repo", overlapTeams("[r1, r2]", "[r2]"), "both claim PAY/r2"},
		{"overlap repo in another case", overlapTeams("[Ledger]", "[ledger]"), "both claim PAY/Ledger"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := LoadTeams(writeTeams(t, tc.body), mapLookup(validEnv))
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q, want %q", err, tc.want)
			}
			var fe *TeamsFileError
			if !errors.As(err, &fe) {
				t.Errorf("error is %T, want *TeamsFileError", err)
			}
		})
	}
}

func overlapTeams(reposA, reposB string) string {
	block := func(slug, repos string) string {
		s := "  - slug: " + slug + "\n    projects:\n      - key: PAY\n"
		if repos != "" {
			s += "        repos: " + repos + "\n"
		}
		return s + "    bitbucket: {url: https://bitbucket.example.com, token_env: WEB_BB_TOKEN, username: bot}\n" +
			"    webhook_secret_env: WEB_HOOK\n    model: mimo-v2.6-pro\n"
	}
	return "teams:\n" + block("a", reposA) + block("b", reposB)
}

// The same project on two servers is no overlap; nor are disjoint repos.
func TestLoadTeamsNoOverlap(t *testing.T) {
	const rest = "    webhook_secret_env: WEB_HOOK\n    model: mimo-v2.6-pro\n"
	const one = "    bitbucket: {url: https://bitbucket.example.com, token_env: WEB_BB_TOKEN, username: bot}\n"
	const other = "    bitbucket: {url: https://other.example.com, token_env: WEB_BB_TOKEN, username: bot}\n"
	body := "teams:\n" +
		"  - slug: a\n    projects: [{key: PAY, repos: [r1]}]\n" + one + rest +
		"  - slug: b\n    projects: [{key: PAY, repos: [r2]}]\n" + one + rest +
		"  - slug: c\n    projects: [{key: PAY}]\n" + other + rest +
		"  - slug: d\n    projects: [{key: CORE}]\n" + other + rest
	teams, disabled, err := LoadTeams(writeTeams(t, body), mapLookup(validEnv))
	if err != nil {
		t.Fatal(err)
	}
	if len(teams) != 4 || len(disabled) != 0 {
		t.Errorf("teams = %d, disabled = %v", len(teams), disabled)
	}
}

// A block without projects is a team that holds only its claims: enabled,
// no projects, and no overlap with a team holding the same server.
func TestLoadTeamsWithoutProjects(t *testing.T) {
	const rest = "    bitbucket: {url: https://bitbucket.example.com, token_env: WEB_BB_TOKEN, username: bot}\n" +
		"    webhook_secret_env: WEB_HOOK\n    model: mimo-v2.6-pro\n"
	body := "teams:\n" +
		"  - slug: claims-only\n" + rest +
		"  - slug: b\n    projects: [{key: PAY}]\n" + rest
	teams, disabled, err := LoadTeams(writeTeams(t, body), mapLookup(validEnv))
	if err != nil {
		t.Fatal(err)
	}
	if len(teams) != 2 || len(disabled) != 0 {
		t.Fatalf("teams = %d, disabled = %v", len(teams), disabled)
	}
	if teams[0].Slug != "claims-only" || teams[0].Projects != nil {
		t.Errorf("team = %s, projects %#v; want nil", teams[0].Slug, teams[0].Projects)
	}
}

// A block disabled for a fault still holds what it names, as far as that
// parses: Load lists it in Held. A bad scope is dropped, never widened to
// its project; a block without a valid url or projects holds nothing; the
// enabled teams are not in Held.
func TestLoadKeepsWhatADisabledBlockHolds(t *testing.T) {
	const rest = "    webhook_secret_env: WEB_HOOK\n    model: mimo-v2.6-pro\n"
	const bb = "    bitbucket: {url: https://bitbucket.example.com/, token_env: %s, username: bot}\n"
	body := "teams:\n" +
		"  - slug: pay\n    projects:\n" +
		"      - {key: PAY}\n" +
		"      - {key: CORE, repos: [ledger, ../x]}\n" +
		"      - {key: BAD, repos: [../x]}\n" +
		"      - {key: ODD, repos: ledger}\n" +
		"      - {key: ../x}\n" +
		fmt.Sprintf(bb, "UNSET_TOKEN") + rest +
		"  - slug: nourl\n    projects: [{key: NOURL}]\n" +
		"    bitbucket: {url: 'ftp://x', token_env: WEB_BB_TOKEN, username: bot}\n" + rest +
		"  - slug: ok\n    projects: [{key: OK}]\n" + fmt.Sprintf(bb, "WEB_BB_TOKEN") + rest
	env := map[string]string{EnvTeamsConfig: writeTeams(t, body)}
	for k, v := range validEnv {
		env[k] = v
	}
	c, err := Load(mapLookup(env))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Teams) != 1 || c.Teams[0].Slug != "ok" || len(c.Disabled) != 2 {
		t.Fatalf("teams = %v, disabled = %v", c.Teams, c.Disabled)
	}
	if len(c.Held) != 1 {
		t.Fatalf("held = %+v, want only pay", c.Held)
	}
	h := c.Held[0]
	want := []ProjectScope{{Key: "PAY"}, {Key: "CORE", Repos: []string{"ledger"}}}
	if h.Slug != "pay" || h.Forge != (Forge{Kind: KindBitbucket, BaseURL: "https://bitbucket.example.com"}) ||
		!reflect.DeepEqual(h.Projects, want) {
		t.Errorf("held = %+v, projects %+v", h, h.Projects)
	}
}

const githubRest = "    github: {token_env: %s, username: octo-bot}\n" +
	"    webhook_secret_env: WEB_HOOK\n    model: mimo-v2.6-pro\n"

func TestLoadGitHubTeam(t *testing.T) {
	rest := fmt.Sprintf(githubRest, "WEB_BB_TOKEN")
	body := "teams:\n" +
		"  - slug: a\n    projects: [{key: octo-org, repos: [.github, My.Api]}]\n    exclude_repos: [\"x-*\"]\n" + rest +
		"  - slug: b\n    projects: [{key: Octo-Org, repos: [web]}]\n" + rest +
		"  - slug: claims-only\n" + rest
	teams, disabled, err := LoadTeams(writeTeams(t, body), mapLookup(validEnv))
	if err != nil || len(teams) != 3 || len(disabled) != 0 {
		t.Fatalf("teams = %v, disabled = %v, err = %v", teams, disabled, err)
	}
	a := teams[0]
	if a.Forge != (Forge{Kind: KindGitHub, BaseURL: "https://github.com", Token: "t2", Username: "octo-bot"}) {
		t.Errorf("forge = %+v", a.Forge)
	}
	if want := []ProjectScope{{Key: "octo-org", Repos: []string{".github", "My.Api"}}}; !reflect.DeepEqual(a.Projects, want) {
		t.Errorf("projects = %+v", a.Projects)
	}
	if a.WebhookSecret != "h2" || !reflect.DeepEqual(a.ExcludeRepos, []string{"x-*"}) {
		t.Errorf("team = %+v", a)
	}

	// One repo in two teams' blocks, in whatever spelling, is the file's fault.
	_, _, err = LoadTeams(writeTeams(t, strings.Replace(body, "[web]", "[my.api]", 1)), mapLookup(validEnv))
	var fe *TeamsFileError
	if !errors.As(err, &fe) || !strings.Contains(err.Error(), "teams a and b both claim octo-org/My.Api") {
		t.Errorf("overlap = %v", err)
	}
}

// A disabled GitHub block holds the repos it names; an owner without any
// holds nothing, as does a block naming both forges.
func TestLoadKeepsWhatADisabledGitHubBlockHolds(t *testing.T) {
	const both = "    bitbucket: {url: https://bitbucket.example.com, token_env: WEB_BB_TOKEN, username: bot}\n"
	body := "teams:\n" +
		"  - slug: down\n    projects: [{key: octo-org, repos: [api, ..]}, {key: whole}, {key: PAY_2, repos: [a]}]\n" +
		fmt.Sprintf(githubRest, "UNSET_TOKEN") +
		"  - slug: both\n    projects: [{key: acme, repos: [api]}]\n" + both + fmt.Sprintf(githubRest, "WEB_BB_TOKEN") +
		"  - slug: ok\n    projects: [{key: octo-org, repos: [api]}]\n" + fmt.Sprintf(githubRest, "WEB_BB_TOKEN")
	env := map[string]string{EnvTeamsConfig: writeTeams(t, body)}
	for k, v := range validEnv {
		env[k] = v
	}
	c, err := Load(mapLookup(env))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Teams) != 1 || c.Teams[0].Slug != "ok" || len(c.Disabled) != 2 || len(c.Held) != 1 {
		t.Fatalf("teams = %v, disabled = %v, held = %v", c.Teams, c.Disabled, c.Held)
	}
	want := &Team{Slug: "down", Projects: []ProjectScope{{Key: "octo-org", Repos: []string{"api"}}},
		Forge: Forge{Kind: KindGitHub, BaseURL: "https://github.com"}}
	if !reflect.DeepEqual(c.Held[0], want) {
		t.Errorf("held = %+v, want %+v", c.Held[0], want)
	}
}

func TestLoadTeamsMissingFile(t *testing.T) {
	_, _, err := LoadTeams(filepath.Join(t.TempDir(), "nope.yaml"), mapLookup(nil))
	if err == nil || !strings.Contains(err.Error(), "not found") || !strings.Contains(err.Error(), EnvTeamsConfig) {
		t.Errorf("err = %v", err)
	}
}

func TestLoadTeamsDirectory(t *testing.T) {
	_, _, err := LoadTeams(t.TempDir(), mapLookup(nil))
	if err == nil || !strings.Contains(err.Error(), "cannot be read") {
		t.Errorf("err = %v", err)
	}
}

// githubBlock turns the base block of TestLoadTeamsBlockErrors into a GitHub
// team's, block being its `github:` value ("" a good one), and sets one more
// key.
func githubBlock(block string, kv ...string) map[string]string {
	if block == "" {
		block = "{token_env: WEB_BB_TOKEN, username: bot}"
	}
	set := map[string]string{"bitbucket": "", "github": block, "projects": "[{key: octo-org, repos: [api]}]"}
	for i := 0; i+1 < len(kv); i += 2 {
		set[kv[i]] = kv[i+1]
	}
	return set
}

// A bad block disables that team only; the other still loads.
func TestLoadTeamsBlockErrors(t *testing.T) {
	const good = `  - slug: good
    projects: [{key: GOOD}]
    bitbucket: {url: https://bitbucket.example.com, token_env: WEB_BB_TOKEN, username: bot}
    webhook_secret_env: WEB_HOOK
    model: mimo-v2.6-pro
`
	base := map[string]string{
		"slug":               "bad",
		"projects":           "[{key: BAD}]",
		"bitbucket":          "{url: https://bitbucket.example.com, token_env: WEB_BB_TOKEN, username: bot}",
		"webhook_secret_env": "WEB_HOOK",
		"model":              "mimo-v2.6-pro",
	}
	for _, tc := range []struct {
		name string
		set  map[string]string // "" deletes the key
		want string
	}{
		{"unknown key", map[string]string{"name": "Bad"}, "name: Extra inputs are not permitted"},
		{"slug missing", map[string]string{"slug": ""}, "slug: Field required"},
		{"slug format", map[string]string{"slug": "Bad_Team"}, "slug: Value error"},
		{"slug not scalar", map[string]string{"slug": "[a]"}, "slug: Input should be a valid string"},
		{"projects not list", map[string]string{"projects": "BAD"}, "projects: Input should be a valid list"},
		{"projects empty", map[string]string{"projects": "[]"}, "projects: Value error"},
		{"project not mapping", map[string]string{"projects": "[BAD]"}, "projects.0: Input should be a valid dictionary"},
		{"project key missing", map[string]string{"projects": "[{repos: [a]}]"}, "projects.0.key: Field required"},
		{"project key blank", map[string]string{"projects": `[{key: " "}]`}, "projects.0.key: Value error"},
		{"project key traversal", map[string]string{"projects": `[{key: "X/../PAY"}]`}, "projects.0.key: Value error, not a Bitbucket project key"},
		{"project key personal", map[string]string{"projects": `[{key: "~jdoe"}]`}, "projects.0.key: Value error, not a Bitbucket project key"},
		{"repo slug dot-dot", map[string]string{"projects": `[{key: BAD, repos: [ok, ".."]}]`}, "projects.0.repos.1: Value error, not a Bitbucket repo slug"},
		{"repo slug slash", map[string]string{"projects": `[{key: BAD, repos: [a/b]}]`}, "projects.0.repos.0: Value error, not a Bitbucket repo slug"},
		{"project unknown key", map[string]string{"projects": "[{key: BAD, repo: a}]"}, "projects.0.repo: Extra inputs"},
		{"repos empty", map[string]string{"projects": "[{key: BAD, repos: []}]"}, "projects.0.repos: Value error"},
		{"repos not list", map[string]string{"projects": "[{key: BAD, repos: a}]"}, "projects.0.repos: Input should be a valid list"},
		{"repos blank entry", map[string]string{"projects": `[{key: BAD, repos: [""]}]`}, "projects.0.repos.0: Value error"},
		{"exclude_repos not list", map[string]string{"exclude_repos": "x"}, "exclude_repos: Input should be a valid list"},
		{"exclude_repos bad glob", map[string]string{"exclude_repos": `["a[", ok]`}, "exclude_repos.0: Value error, not a valid glob"},
		{"bitbucket missing", map[string]string{"bitbucket": ""}, "bitbucket, github: Value error, exactly one of the two is required"},
		{"bitbucket and github", map[string]string{"github": "{token_env: WEB_BB_TOKEN, username: bot}"}, "bitbucket, github: Value error, exactly one of the two is required"},
		{"github not mapping", githubBlock("x"), "github: Input should be a valid dictionary"},
		{"github url", githubBlock("{url: https://github.com, token_env: WEB_BB_TOKEN, username: bot}"), "github.url: Extra inputs"},
		{"github username missing", githubBlock("{token_env: WEB_BB_TOKEN}"), "github.username: Field required"},
		{"github token unset", githubBlock("{token_env: NOPE, username: bot}"), "github.token_env: environment variable NOPE is not set"},
		{"github owner without repos", githubBlock("", "projects", "[{key: octo-org}]"), "projects.0.repos: Field required, repositories are named one by one on GitHub"},
		{"github owner with no repo", githubBlock("", "projects", "[{key: octo-org, repos: []}]"), "projects.0.repos: Value error"},
		{"github owner format", githubBlock("", "projects", "[{key: PAY_2, repos: [a]}]"), "projects.0.key: Value error, not an owner name"},
		{"github repo format", githubBlock("", "projects", `[{key: octo-org, repos: [".."]}]`), "projects.0.repos.0: Value error, not a repository name"},
		{"github webhook secret missing", githubBlock("", "webhook_secret_env", ""), "webhook_secret_env: Field required"},
		{"bitbucket not mapping", map[string]string{"bitbucket": "x"}, "bitbucket: Input should be a valid dictionary"},
		{"bitbucket unknown key", map[string]string{"bitbucket": "{url: https://b.example.com, token_env: WEB_BB_TOKEN, username: bot, token: x}"}, "bitbucket.token: Extra inputs"},
		{"bitbucket url missing", map[string]string{"bitbucket": "{token_env: WEB_BB_TOKEN, username: bot}"}, "bitbucket.url: Field required"},
		{"bitbucket username blank", map[string]string{"bitbucket": `{url: https://b.example.com, token_env: WEB_BB_TOKEN, username: ""}`}, "bitbucket.username: Value error"},
		{"bitbucket token_env missing", map[string]string{"bitbucket": "{url: https://b.example.com, username: bot}"}, "bitbucket.token_env: Field required"},
		{"url scheme", map[string]string{"bitbucket": "{url: ftp://b.example.com, token_env: WEB_BB_TOKEN, username: bot}"}, "scheme must be http or https"},
		{"url host", map[string]string{"bitbucket": "{url: 'https://', token_env: WEB_BB_TOKEN, username: bot}"}, "host required"},
		{"url userinfo", map[string]string{"bitbucket": "{url: 'https://u:p@b.example.com', token_env: WEB_BB_TOKEN, username: bot}"}, "userinfo"},
		{"url query", map[string]string{"bitbucket": "{url: 'https://b.example.com/?a=1', token_env: WEB_BB_TOKEN, username: bot}"}, "query"},
		{"url unparseable", map[string]string{"bitbucket": "{url: 'https://b.example.com/%zz', token_env: WEB_BB_TOKEN, username: bot}"}, "not a URL"},
		{"token unset", map[string]string{"bitbucket": "{url: https://b.example.com, token_env: NOPE, username: bot}"}, "environment variable NOPE is not set"},
		{"token empty", map[string]string{"bitbucket": "{url: https://b.example.com, token_env: EMPTY, username: bot}"}, "environment variable EMPTY is empty"},
		{"webhook secret missing", map[string]string{"webhook_secret_env": ""}, "webhook_secret_env: Field required"},
		{"webhook secret unset", map[string]string{"webhook_secret_env": "NOPE"}, "webhook_secret_env: environment variable NOPE is not set"},
		{"model missing", map[string]string{"model": ""}, "model: Field required"},
		{"model unknown", map[string]string{"model": "no-such-model"}, `model: model "no-such-model"`},
		{"model not a chat model", map[string]string{"model": "text-embedding-3-small"}, "model: "},
		{"reasoning_effort not accepted", map[string]string{"reasoning_effort": "turbo"}, `reasoning_effort "turbo" is not accepted`},
		{"reasoning_effort off", map[string]string{"reasoning_effort": "none"}, "switches reasoning off"},
		{"reasoning_effort blank", map[string]string{"reasoning_effort": `" "`}, "reasoning_effort: Value error"},
		{"api_key_env blank", map[string]string{"api_key_env": `""`}, "api_key_env: Value error"},
		{"api_key_env unset", map[string]string{"api_key_env": "NOPE"}, "api_key_env: environment variable NOPE is not set"},
		{"api_key_env empty", map[string]string{"api_key_env": "EMPTY"}, "api_key_env: environment variable EMPTY is empty"},
		{"language", map[string]string{"language": "fr"}, "language: Input should be 'de' or 'en'"},
		{"security_scan", map[string]string{"security_scan": "maybe"}, "security_scan: Input should be a valid boolean"},
		{"duplicate key", map[string]string{"model: m\n    model": "m"}, "model: Duplicate key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kv := map[string]string{}
			for k, v := range base {
				kv[k] = v
			}
			for k, v := range tc.set {
				if v == "" {
					delete(kv, k)
				} else {
					kv[k] = v
				}
			}
			var b strings.Builder
			b.WriteString("teams:\n" + good)
			first := true
			for _, k := range []string{"slug", "projects", "exclude_repos", "bitbucket", "github", "webhook_secret_env",
				"model", "api_key_env", "reasoning_effort", "language", "security_scan", "name", "model: m\n    model"} {
				v, ok := kv[k]
				if !ok {
					continue
				}
				if first {
					b.WriteString("  - ")
					first = false
				} else {
					b.WriteString("    ")
				}
				b.WriteString(k + ": " + v + "\n")
			}
			env := map[string]string{"EMPTY": " "}
			for k, v := range validEnv {
				env[k] = v
			}
			teams, disabled, err := LoadTeams(writeTeams(t, b.String()), mapLookup(env))
			if err != nil {
				t.Fatalf("file error: %v", err)
			}
			if len(teams) != 1 || teams[0].Slug != "good" {
				t.Errorf("enabled = %v, want only good", teams)
			}
			if len(disabled) != 1 {
				t.Fatalf("disabled = %v", disabled)
			}
			for _, reason := range disabled {
				if !strings.Contains(reason, tc.want) {
					t.Errorf("reason %q, want %q", reason, tc.want)
				}
			}
		})
	}
}

// A token pasted into a *_env key, or into the slug, is never repeated: not
// in the reason (the status page shows it) and not in the log line.
func TestDisableReasonNeverQuotesAValue(t *testing.T) {
	const pasted = "BBDC-NzQ2MjSECRET/x+y=="
	const mixed = "NzQ2MjSECRETxy"
	rest := "    projects: [{key: PAY}]\n    model: mimo-v2.6-pro\n"
	body := "teams:\n" +
		"  - slug: tok\n    bitbucket: {url: https://b.example.com, token_env: '" + pasted + "', username: bot}\n" +
		"    webhook_secret_env: WEB_HOOK\n" + rest +
		"  - slug: hook\n    bitbucket: {url: https://b.example.com, token_env: WEB_BB_TOKEN, username: bot}\n" +
		"    webhook_secret_env: '" + pasted + "'\n" + rest +
		"  - slug: key\n    bitbucket: {url: https://b.example.com, token_env: WEB_BB_TOKEN, username: bot}\n" +
		"    webhook_secret_env: WEB_HOOK\n    api_key_env: " + mixed + "\n" + rest +
		"  - slug: '" + pasted + "'\n    bitbucket: {url: https://b.example.com, token_env: WEB_BB_TOKEN, username: bot}\n" +
		"    webhook_secret_env: WEB_HOOK\n" + rest
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	teams, disabled, err := LoadTeams(writeTeams(t, body), mapLookup(validEnv))
	if err != nil {
		t.Fatal(err)
	}
	if len(teams) != 0 || len(disabled) != 4 {
		t.Fatalf("enabled %d, disabled %v", len(teams), disabled)
	}
	for slug, want := range map[string]string{
		"tok":      "bitbucket.token_env: the value is not a variable name",
		"hook":     "webhook_secret_env: the value is not a variable name",
		"key":      "api_key_env: the environment variable named there is not set",
		"teams[3]": "slug: Value error, slug must match",
	} {
		if !strings.Contains(disabled[slug], want) {
			t.Errorf("%s: reason %q, want %q", slug, disabled[slug], want)
		}
	}
	for slug, reason := range disabled {
		if strings.Contains(slug+reason, "SECRET") {
			t.Errorf("disabled[%q] = %q quotes the value", slug, reason)
		}
	}
	if strings.Contains(logs.String(), "SECRET") || !strings.Contains(logs.String(), "team_disabled team=tok") {
		t.Errorf("log = %s", logs.String())
	}
}

func TestValidNames(t *testing.T) {
	for _, k := range []string{"PAY", "pay", "P", "PAY_2", strings.Repeat("A", 128)} {
		if !ValidProjectKey(k) {
			t.Errorf("key %q refused", k)
		}
	}
	for _, k := range []string{"", "1PAY", "_PAY", "~jdoe", "X/../PAY", "PAY-2", "PAY ", "PAY%2F", strings.Repeat("A", 129)} {
		if ValidProjectKey(k) {
			t.Errorf("key %q accepted", k)
		}
	}
	for _, s := range []string{"api", "Ledger", "1st", "my.repo-1_x", "a..b", strings.Repeat("a", 128)} {
		if !ValidRepoSlug(s) {
			t.Errorf("slug %q refused", s)
		}
	}
	for _, s := range []string{"", ".", "..", ".hidden", "-x", "a/b", "a?b", "a#b", "a b", "a%2Fb", strings.Repeat("a", 129)} {
		if ValidRepoSlug(s) {
			t.Errorf("slug %q accepted", s)
		}
	}
}

func TestForgeNames(t *testing.T) {
	bb, gh := Forge{Kind: KindBitbucket}, Forge{Kind: KindGitHub}
	for _, tc := range []struct {
		what string
		f    Forge
		name string
		want bool
	}{
		{"project", bb, "PAY_2", true},
		{"project", bb, "octo-org", false},
		{"project", Forge{}, "PAY_2", true},
		{"project", Forge{}, "octo-org", false},
		{"project", gh, "octo-org", true},
		{"project", gh, "1st", true},
		{"project", gh, strings.Repeat("a", 39), true},
		{"project", gh, strings.Repeat("a", 40), false},
		{"project", gh, "", false},
		{"project", gh, "-octo", false},
		{"project", gh, "PAY_2", false},
		{"project", gh, "a/b", false},
		{"project", gh, "..", false},
		{"repo", bb, "my.repo-1_x", true},
		{"repo", bb, ".github", false},
		{"repo", Forge{}, ".github", false},
		{"repo", gh, ".github", true},
		{"repo", gh, "my.repo-1_x", true},
		{"repo", gh, strings.Repeat("a", 100), true},
		{"repo", gh, strings.Repeat("a", 101), false},
		{"repo", gh, "", false},
		{"repo", gh, ".", false},
		{"repo", gh, "..", false},
		{"repo", gh, "a/b", false},
		{"repo", gh, "a b", false},
	} {
		valid := tc.f.ValidProject
		if tc.what == "repo" {
			valid = tc.f.ValidRepo
		}
		if got := valid(tc.name); got != tc.want {
			t.Errorf("kind %q: %s %q valid = %v, want %v", tc.f.Kind, tc.what, tc.name, got, tc.want)
		}
	}
	if !bb.WholeProjects() || !(Forge{}).WholeProjects() || gh.WholeProjects() {
		t.Error("whole projects are Bitbucket's alone")
	}
	if bb.ProjectNoun() != "Bitbucket project" || (Forge{}).ProjectNoun() != "Bitbucket project" || gh.ProjectNoun() != "GitHub owner" {
		t.Errorf("nouns %q, %q, %q", bb.ProjectNoun(), (Forge{}).ProjectNoun(), gh.ProjectNoun())
	}
}

func TestPRURL(t *testing.T) {
	for _, tc := range []struct{ kind, base, project, repo, want string }{
		{KindBitbucket, "https://bb.example/ctx/", "P", "a b",
			"https://bb.example/ctx/projects/P/repos/a%20b/pull-requests/7/overview"},
		{"", "https://bb.example", "P", "r", "https://bb.example/projects/P/repos/r/pull-requests/7/overview"},
		{KindBitbucket, "https://u:p@bb.example?x=1#f", "P", "a b",
			"https://bb.example/projects/P/repos/a%20b/pull-requests/7/overview"},
		// A key or slug never adds a path segment.
		{KindBitbucket, "https://bb.example/ctx", "X/", "a b",
			"https://bb.example/ctx/projects/X%2F/repos/a%20b/pull-requests/7/overview"},
		{KindBitbucket, "not a url", "P", "r", ""},
		{KindBitbucket, "://", "P", "r", ""},
		{KindGitHub, "https://github.com", "octo-org", "my.repo", "https://github.com/octo-org/my.repo/pull/7"},
		{KindGitHub, "https://u:p@ghe.example/ctx?x=1#f", "o/x", "a b", "https://ghe.example/ctx/o%2Fx/a%20b/pull/7"},
		{KindGitHub, "not a url", "o", "r", ""},
	} {
		if got := (Forge{Kind: tc.kind, BaseURL: tc.base}).PRURL(tc.project, tc.repo, 7); got != tc.want {
			t.Errorf("PRURL(%q, %q) = %q, want %q", tc.kind, tc.base, got, tc.want)
		}
	}
}

func TestOSLookup(t *testing.T) {
	t.Setenv("MALONEY_TEST_VAR", "x")
	if v, ok := OSLookup("MALONEY_TEST_VAR"); !ok || v != "x" {
		t.Errorf("OSLookup = %q, %v", v, ok)
	}
}
