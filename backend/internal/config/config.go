// Package config is the two-layer configuration: the instance environment
// (BACKEND_*: where the process listens, where it keeps its state, who may
// see the status page, the scan budget) and one file, which BACKEND_MODE
// chooses.
//
// In bitbucket mode that is teams.yaml: one block per team, secrets
// referenced by env var name, never written into the file. In github mode it
// is repos.yaml, a plain list of github.com repositories; there are no teams,
// and since every table is keyed by one, Load makes up a single team
// (GitHubTeamSlug) that holds them all, its settings from the environment.
//
// An instance env fault aborts startup, every fault reported at once and
// named by its variable. A file-level teams.yaml fault (missing, unparseable,
// no teams, duplicate slug, two teams claiming the same repo) aborts too. A
// fault inside one team's block disables that team only, reason logged with
// team=<slug>; the instance still boots. Any repos.yaml fault aborts: with
// one team there is nothing left to run without it.
package config

import (
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	kitenv "github.com/trick77/ship/kit/env"
	"github.com/trick77/ship/kit/logging"
)

// Env variable names: the whole instance surface.
const (
	EnvAddr                = "BACKEND_ADDR"
	EnvLogLevel            = "BACKEND_LOG_LEVEL"
	EnvDataDir             = "BACKEND_DATA_DIR"
	EnvMode                = "BACKEND_MODE"
	EnvTeamsConfig         = "BACKEND_TEAMS_CONFIG"
	EnvReposConfig         = "BACKEND_REPOS_CONFIG"
	EnvGitHubToken         = "BACKEND_GITHUB_TOKEN" //nolint:gosec // G101: a variable name, not a credential
	EnvLLMModel            = "BACKEND_LLM_MODEL"
	EnvLLMAPIKey           = "BACKEND_LLM_API_KEY" //nolint:gosec // G101: a variable name, not a credential
	EnvLLMReasoningEffort  = "BACKEND_LLM_REASONING_EFFORT"
	EnvScanDayStart        = "BACKEND_SCAN_DAY_START"
	EnvScanMaxCalls        = "BACKEND_SCAN_MAX_CALLS_PER_DAY"
	EnvScanMaxRepos        = "BACKEND_SCAN_MAX_REPOS_PER_DAY"
	EnvScanMaxUSD          = "BACKEND_SCAN_MAX_USD_PER_DAY"
	EnvScanMaxChunks       = "BACKEND_SCAN_MAX_CHUNKS_PER_REPO"
	EnvScanMaxComments     = "BACKEND_SCAN_MAX_COMMENTS_PER_PR"
	EnvScanChunkTokens     = "BACKEND_SCAN_CHUNK_TOKENS" //nolint:gosec // G101: a variable name, not a credential
	EnvScanRescanAfter     = "BACKEND_SCAN_RESCAN_AFTER_DAYS"
	EnvCloneMaxBytes       = "BACKEND_CLONE_MAX_BYTES"
	EnvGitCAFile           = "BACKEND_GIT_CA_FILE"
	EnvPublicFQDN          = "BACKEND_PUBLIC_FQDN"
	EnvAdminToken          = "BACKEND_ADMIN_TOKEN" //nolint:gosec // G101: a variable name, not a credential
	EnvOIDCIssuer          = "BACKEND_OIDC_ISSUER"
	EnvOIDCClientID        = "BACKEND_OIDC_CLIENT_ID"
	EnvOIDCClientSecret    = "BACKEND_OIDC_CLIENT_SECRET" //nolint:gosec // G101: a variable name, not a credential
	DefaultAddr            = ":8080"
	DefaultDataDir         = "/data"
	DefaultTeamsConfig     = "teams.yaml"
	DefaultReposConfig     = "repos.yaml"
	DefaultScanDayStart    = "02:00"
	DefaultScanMaxCalls    = 3
	DefaultScanMaxRepos    = 1
	DefaultScanMaxUSD      = "3"
	DefaultScanMaxChunks   = 10
	DefaultScanMaxComments = 10
	DefaultChunkTokens     = 150000
	DefaultRescanAfterDays = 90
	DefaultCloneMaxBytes   = 2 << 30 // 2 GiB
)

// EnvEvalsLLMKey holds the gateway key `maloney evals` asks with when its
// stdin does not. The service never reads it.
const EnvEvalsLLMKey = "BACKEND_EVALS_LLM_KEY" //nolint:gosec // G101: a variable name, not a credential

// Mode is what an instance works on (BACKEND_MODE).
type Mode string

// The two modes. The zero value counts as ModeBitbucket.
const (
	// ModeBitbucket: teams from teams.yaml, repositories on Bitbucket.
	ModeBitbucket Mode = "bitbucket"
	// ModeGitHub: no teams, one list of github.com repositories.
	ModeGitHub Mode = "github"
)

// modeBound is every variable exactly one mode reads. Set in the other mode
// it is a fault: it would be ignored while the environment looks set up for
// it.
var modeBound = []struct {
	name string
	mode Mode
}{
	{EnvTeamsConfig, ModeBitbucket},
	{EnvScanMaxComments, ModeBitbucket},
	{EnvReposConfig, ModeGitHub},
	{EnvGitHubToken, ModeGitHub},
	{EnvLLMModel, ModeGitHub},
	{EnvLLMAPIKey, ModeGitHub},
	{EnvLLMReasoningEffort, ModeGitHub},
}

// DBFile is the SQLite file's name inside the data dir.
const DBFile = "maloney.db"

const (
	// MinAdminTokenBytes is the shortest admin token accepted: it signs every
	// session cookie, and one cookie is enough to guess at it offline.
	MinAdminTokenBytes = 32
	// MaxAdminTokenBytes is the longest: the login form caps its body at a
	// multiple of it, so a longer token could never log in.
	MaxAdminTokenBytes = 2 << 10
	// OIDCCallbackPath is where the provider sends the browser back to.
	OIDCCallbackPath = "/auth/callback"
)

// Scan is the instance's daily per-team scan budget. Whether a team scans
// at all is Team.SecurityScan.
type Scan struct {
	// DayStartHour and DayStartMinute are when the scan day begins, in the
	// process's local time (TZ).
	DayStartHour, DayStartMinute int
	// MaxCallsPerDay is the model calls per team and scan day.
	MaxCallsPerDay int
	// MaxReposPerDay is the repos per team and scan day that get scan work
	// or a report PR opened by a retried report: each can put a report PR
	// before the team, and a team works through only so many a day.
	MaxReposPerDay int
	// MaxNanoUSDPerDay is the model spend per team and scan day, in nano USD
	// (the calls table's unit): the call budget bounds calls, not money, and
	// one call on a large chunk or an expensive model costs many cheap ones.
	MaxNanoUSDPerDay int64
	// MaxChunksPerRepo is the chunks one scan has answered before it ends
	// with files left unread (store.EndChunkLimit), the file it is in read to
	// its end first: a large repo would
	// otherwise hold the team's only scan slot for days. The file order puts
	// entry points first, so the cut takes the tail; the repo's next scan
	// reads it.
	MaxChunksPerRepo int
	// MaxCommentsPerPR is the finding comments one report PR holds: a team
	// cannot work through an unbounded PR. The findings over it wait for the
	// next PR, opened once this one is merged or declined, unless the repo
	// changed beyond the PR's marker file meanwhile: then the next scan
	// reports them.
	MaxCommentsPerPR int
	// ChunkTokens is the repository content per scan call.
	ChunkTokens int
	// RescanAfterDays is how long a file that did not change counts as read,
	// and a repository profile is reused: prompts change and a model's answers
	// vary, so an old answer is asked for again.
	RescanAfterDays int
	// CloneMaxBytes is the largest clone kept on disk; a repo over it is
	// skipped with a fixed status.
	CloneMaxBytes int64
}

// Config is the instance layer plus every resolved team.
type Config struct {
	Addr     string
	LogLevel string
	// DataDir holds the SQLite file, the clones and the instance's eval runs.
	DataDir string
	// Mode is asked through GitHubMode, which knows the zero value.
	Mode Mode
	// TeamsPath is set in bitbucket mode only, ReposPath in github mode only.
	TeamsPath, ReposPath string
	// GitCAFile is a PEM bundle git trusts for https remotes in place of its
	// own store: the git binary ignores SSL_CERT_FILE, so a TLS-inspecting
	// proxy's CA reaches it only this way. Empty: git's own store.
	GitCAFile string
	// PublicURL is how the forges reach this instance, the webhook URLs'
	// base: https://<BACKEND_PUBLIC_FQDN>, no trailing slash. "" (no host
	// name set) leaves onboarding off.
	PublicURL string
	// AdminToken is the status page's login that always works and the key of
	// its session cookies; never logged. Required beside OIDC too: it is the
	// way in while the provider is down.
	AdminToken string
	// The OIDC fields are all set or all empty (OIDCEnabled). OIDCIssuer is the provider's https URL as configured, a trailing slash
	// kept: it must equal the discovery document's issuer exactly, and
	// Auth0's and Authentik's end in one.
	OIDCIssuer   string
	OIDCClientID string
	// OIDCClientSecret is never logged.
	OIDCClientSecret string
	Scan             Scan
	// Teams are the enabled teams in file order; Disabled the rest by slug,
	// with the reason. A slug is in exactly one of the two. In github mode
	// Teams is the one implicit team and nothing is ever in Disabled or Held.
	Teams    []*Team
	Disabled map[string]string
	// Held are the teams disabled for a fault in their block, reduced to
	// what the block still names (HeldBy): a disabled team still holds its
	// projects, so no other team can claim them. Only the onboarding's
	// holder list reads it; the boot checks do not, so a broken block never
	// aborts the boot.
	Held []*Team
}

// DBPath is the SQLite file inside the data dir.
func (c *Config) DBPath() string { return filepath.Join(c.DataDir, DBFile) }

// EvalsPath is the directory of the eval runs made on this instance.
func (c *Config) EvalsPath() string { return filepath.Join(c.DataDir, "evals") }

// GitHubMode reports whether the instance runs in github mode; the zero Mode
// is bitbucket.
func (c *Config) GitHubMode() bool { return c.Mode == ModeGitHub }

// OIDCEnabled reports whether the login offers an OIDC provider beside the
// admin token.
func (c *Config) OIDCEnabled() bool { return c.OIDCIssuer != "" }

// OIDCRedirectURL is the redirect URL to register at the OIDC provider.
func (c *Config) OIDCRedirectURL() string { return c.PublicURL + OIDCCallbackPath }

// dayStartRE is a strict 24h HH:MM: two digits each side.
var dayStartRE = regexp.MustCompile(`^([01][0-9]|2[0-3]):([0-5][0-9])$`)

// positive is an int with a floor of 1: a zero budget or chunk would boot
// clean and then never scan anything.
func positive(r *kitenv.Reader, name string, def int) int {
	v := r.Int(name, def)
	if v < 1 {
		r.Fail("%s: must be a positive integer, got %d", name, v)
	}
	return v
}

// usdRE is a plain decimal dollar amount: digits, at most nine decimals (one
// nano USD). No sign, no exponent, no thousands separator.
var usdRE = regexp.MustCompile(`^([0-9]+)(?:\.([0-9]{1,9}))?$`)

// dollars is a positive dollar amount in nano USD, parsed exactly: a float
// would turn 0.1 into a sliver less.
func dollars(r *kitenv.Reader, name, def string) int64 {
	v := r.String(name, def)
	n, ok := ParseNanoUSD(v)
	if !ok {
		r.Fail("%s: must be a positive amount in US dollars with at most 9 decimals, such as 3 or 2.50, got %q", name, v)
	}
	return n
}

// ParseNanoUSD is s, a decimal dollar amount (usdRE), in nano USD; false
// for zero, a malformed amount or one past int64.
func ParseNanoUSD(s string) (int64, bool) {
	m := usdRE.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	whole, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || whole > (math.MaxInt64-999_999_999)/1_000_000_000 {
		return 0, false
	}
	var frac int64
	if m[2] != "" {
		frac, _ = strconv.ParseInt(m[2]+strings.Repeat("0", 9-len(m[2])), 10, 64)
	}
	n := whole*1_000_000_000 + frac
	return n, n > 0
}

// setEmpty reports a variable set to blank. kit's reader takes blank as
// unset (the default); for the scan day start blank is a typo, not a choice.
func setEmpty(lookup func(string) (string, bool), name string) bool {
	v, ok := lookup(name)
	return ok && strings.TrimSpace(v) == ""
}

// loadAuth reads the admin token and the optional OIDC provider into c. Some
// of the provider's variables without the others are a fault: the login would
// lack its button while the environment looks set up for one. No value is
// ever quoted: a secret may sit in the wrong variable.
func loadAuth(r *kitenv.Reader, c *Config) {
	c.AdminToken = r.Required(EnvAdminToken)
	if n := len(c.AdminToken); n > 0 && n < MinAdminTokenBytes {
		r.Fail("%s: must be at least %d bytes", EnvAdminToken, MinAdminTokenBytes)
	} else if n > MaxAdminTokenBytes {
		r.Fail("%s: must be at most %d bytes", EnvAdminToken, MaxAdminTokenBytes)
	}

	c.OIDCIssuer = r.String(EnvOIDCIssuer, "")
	c.OIDCClientID = r.String(EnvOIDCClientID, "")
	c.OIDCClientSecret = r.String(EnvOIDCClientSecret, "")
	if c.OIDCIssuer == "" && c.OIDCClientID == "" && c.OIDCClientSecret == "" {
		return
	}
	for _, v := range []struct{ name, value string }{
		{EnvOIDCIssuer, c.OIDCIssuer}, {EnvOIDCClientID, c.OIDCClientID}, {EnvOIDCClientSecret, c.OIDCClientSecret},
	} {
		if v.value == "" {
			r.Fail("%s: required, the other OIDC variables are set", v.name)
		}
	}
	if r.String(EnvPublicFQDN, "") == "" {
		r.Fail("%s: required by the OIDC login, its redirect URL is https://<fqdn>%s", EnvPublicFQDN, OIDCCallbackPath)
	}
	if c.OIDCIssuer != "" {
		if u, err := url.Parse(c.OIDCIssuer); err != nil || u.Scheme != "https" || u.Hostname() == "" {
			r.Fail("%s: must be an absolute https URL with a host", EnvOIDCIssuer)
		}
	}
}

// loadMode reads the mode into c with what depends on it, and returns the
// github mode's team, its repositories still to be read; nil in bitbucket
// mode.
func loadMode(r *kitenv.Reader, c *Config) *Team {
	c.Mode = Mode(r.String(EnvMode, string(ModeBitbucket)))
	if c.Mode != ModeBitbucket && c.Mode != ModeGitHub {
		// Which variables belong is unknown without a mode, so none is judged.
		r.Fail("%s: must be %s or %s, got %q", EnvMode, ModeGitHub, ModeBitbucket, c.Mode)
		return nil
	}
	for _, b := range modeBound {
		if b.mode != c.Mode && r.String(b.name, "") != "" {
			r.Fail("%s: read in %s mode only, and %s is %s; remove it", b.name, b.mode, EnvMode, c.Mode)
		}
	}
	if !c.GitHubMode() {
		c.TeamsPath = r.String(EnvTeamsConfig, DefaultTeamsConfig)
		return nil
	}
	c.ReposPath = r.String(EnvReposConfig, DefaultReposConfig)
	return loadGitHubTeam(r)
}

// LoadEnv reads the instance layer from lookup (os.LookupEnv in production).
// Every fault is collected and reported at once.
func LoadEnv(lookup func(string) (string, bool)) (*Config, error) {
	c, _, err := loadEnv(lookup)
	return c, err
}

// loadEnv is LoadEnv plus loadMode's team.
func loadEnv(lookup func(string) (string, bool)) (*Config, *Team, error) {
	r := kitenv.New(func(name string) string { v, _ := lookup(name); return v })
	c := &Config{
		Addr:      r.String(EnvAddr, DefaultAddr),
		LogLevel:  r.String(EnvLogLevel, "info"),
		DataDir:   r.String(EnvDataDir, DefaultDataDir),
		GitCAFile: r.String(EnvGitCAFile, ""),
		Scan: Scan{
			MaxCallsPerDay:   positive(r, EnvScanMaxCalls, DefaultScanMaxCalls),
			MaxReposPerDay:   positive(r, EnvScanMaxRepos, DefaultScanMaxRepos),
			MaxNanoUSDPerDay: dollars(r, EnvScanMaxUSD, DefaultScanMaxUSD),
			MaxChunksPerRepo: positive(r, EnvScanMaxChunks, DefaultScanMaxChunks),
			MaxCommentsPerPR: positive(r, EnvScanMaxComments, DefaultScanMaxComments),
			ChunkTokens:      positive(r, EnvScanChunkTokens, DefaultChunkTokens),
			RescanAfterDays:  positive(r, EnvScanRescanAfter, DefaultRescanAfterDays),
			CloneMaxBytes:    int64(positive(r, EnvCloneMaxBytes, DefaultCloneMaxBytes)),
		},
		Disabled: map[string]string{},
	}
	team := loadMode(r, c)
	if _, _, err := net.SplitHostPort(c.Addr); err != nil {
		r.Fail("%s: must be host:port or :port, got %q", EnvAddr, c.Addr)
	}
	if _, err := logging.ParseLevel(c.LogLevel); err != nil {
		r.Fail("%s: %v", EnvLogLevel, err)
	}
	if fqdn := r.String(EnvPublicFQDN, ""); fqdn != "" {
		if u, ok := publicURL(fqdn); !ok {
			r.Fail("%s: want a bare host name such as maloney.example.com (no scheme, port, path or trailing dot), got %q",
				EnvPublicFQDN, fqdn)
		} else {
			c.PublicURL = u
		}
	}
	loadAuth(r, c)
	start := r.String(EnvScanDayStart, DefaultScanDayStart)
	if setEmpty(lookup, EnvScanDayStart) {
		start = ""
	}
	if m := dayStartRE.FindStringSubmatch(start); m == nil {
		r.Fail("%s: must be HH:MM (24h), got %q", EnvScanDayStart, start)
	} else {
		c.Scan.DayStartHour, _ = strconv.Atoi(m[1])
		c.Scan.DayStartMinute, _ = strconv.Atoi(m[2])
	}
	if c.GitCAFile != "" {
		if err := readableFile(c.GitCAFile); err != nil {
			r.Fail("%s: %v", EnvGitCAFile, err)
		}
	}
	if err := r.Err(); err != nil {
		return nil, nil, err
	}
	return c, team, nil
}

// readableFile refuses what git could not read as a CA bundle at the first
// fetch: better at boot than on every repository of the first scan.
func readableFile(path string) error {
	f, err := os.Open(path) //nolint:gosec // G304: an operator-set path, opened only to check it
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s: not a regular file", path)
	}
	return nil
}

// hostLabelRE is one DNS label: letters, digits and inner hyphens.
var hostLabelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// publicURL is https://<fqdn> for a bare host name. Judged by the parsed
// host, so a scheme, a port, a path or a trailing dot (which would boot and
// then write webhook URLs no forge can reach) is a startup error.
func publicURL(fqdn string) (string, bool) {
	u, err := url.Parse("https://" + fqdn)
	if err != nil || u.Hostname() != fqdn || len(fqdn) > 253 {
		return "", false
	}
	host := strings.ToLower(fqdn)
	for label := range strings.SplitSeq(host, ".") {
		if !hostLabelRE.MatchString(label) {
			return "", false
		}
	}
	return "https://" + host, true
}

// Load is the instance env plus every team from BACKEND_TEAMS_CONFIG, or in
// github mode the one team holding the repositories BACKEND_REPOS_CONFIG
// lists.
func Load(lookup func(string) (string, bool)) (*Config, error) { return load(lookup, true) }

// LoadWithoutModelKeys is Load for `maloney evals`, which asks with a key of
// its own: no team's is read, and one that is missing disables no team.
func LoadWithoutModelKeys(lookup func(string) (string, bool)) (*Config, error) {
	return load(lookup, false)
}

func load(lookup func(string) (string, bool), modelKeys bool) (*Config, error) {
	c, team, err := loadEnv(lookup)
	if err != nil {
		return nil, err
	}
	if c.GitHubMode() {
		if team.Projects, err = loadRepos(c.ReposPath); err != nil {
			return nil, err
		}
		c.Teams = []*Team{team}
		return c, nil
	}
	teams, disabled, held, err := loadTeams(c.TeamsPath, lookup, modelKeys)
	if err != nil {
		return nil, err
	}
	c.Teams, c.Disabled, c.Held = teams, disabled, held
	return c, nil
}

// OSLookup is os.LookupEnv, the production lookup.
func OSLookup(name string) (string, bool) { return os.LookupEnv(name) }
