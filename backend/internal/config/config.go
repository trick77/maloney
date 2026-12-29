// Package config is the two-layer configuration: the instance environment
// (BACKEND_*: where the process listens, where it keeps its state, who may
// see the status page, the scan budget) and teams.yaml (one block per team, secrets referenced by env var
// name, never written into the file).
//
// An instance env fault aborts startup, every fault reported at once and
// named by its variable. A file-level teams.yaml fault (missing, unparseable,
// no teams, duplicate slug, two teams claiming the same repo) aborts too. A
// fault inside one team's block disables that team only, reason logged with
// team=<slug>; the instance still boots.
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
	EnvTeamsConfig         = "BACKEND_TEAMS_CONFIG"
	EnvScanDayStart        = "BACKEND_SCAN_DAY_START"
	EnvScanMaxCalls        = "BACKEND_SCAN_MAX_CALLS_PER_DAY"
	EnvScanMaxRepos        = "BACKEND_SCAN_MAX_REPOS_PER_DAY"
	EnvScanMaxUSD          = "BACKEND_SCAN_MAX_USD_PER_DAY"
	EnvScanMaxChunks       = "BACKEND_SCAN_MAX_CHUNKS_PER_REPO"
	EnvScanMaxComments     = "BACKEND_SCAN_MAX_COMMENTS_PER_PR"
	EnvScanChunkTokens     = "BACKEND_SCAN_CHUNK_TOKENS" //nolint:gosec // G101: a variable name, not a credential
	EnvCloneMaxBytes       = "BACKEND_CLONE_MAX_BYTES"
	EnvGitCAFile           = "BACKEND_GIT_CA_FILE"
	EnvPublicFQDN          = "BACKEND_PUBLIC_FQDN"
	EnvAuthMode            = "BACKEND_AUTH_MODE"
	EnvOIDCIssuer          = "BACKEND_OIDC_ISSUER"
	EnvOIDCClientID        = "BACKEND_OIDC_CLIENT_ID"
	EnvOIDCClientSecret    = "BACKEND_OIDC_CLIENT_SECRET" //nolint:gosec // G101: a variable name, not a credential
	EnvSessionSecret       = "BACKEND_SESSION_SECRET"     //nolint:gosec // G101: a variable name, not a credential
	DefaultAddr            = ":8080"
	DefaultDataDir         = "/data"
	DefaultTeamsConfig     = "teams.yaml"
	DefaultScanDayStart    = "02:00"
	DefaultScanMaxCalls    = 3
	DefaultScanMaxRepos    = 1
	DefaultScanMaxUSD      = "3"
	DefaultScanMaxChunks   = 10
	DefaultScanMaxComments = 10
	DefaultChunkTokens     = 150000
	DefaultCloneMaxBytes   = 2 << 30 // 2 GiB
)

// DBFile is the SQLite file's name inside the data dir.
const DBFile = "maloney.db"

// The auth modes, BACKEND_AUTH_MODE's values, and what AuthOIDC needs.
const (
	// AuthNone shows the status page to nobody: its tabs only say that
	// sign-in is not set up.
	AuthNone = "none"
	// AuthOIDC serves it after a login at the OIDC provider.
	AuthOIDC = "oidc"
	// MinSessionSecret is the shortest session secret accepted, in bytes.
	MinSessionSecret = 32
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
	// with the files left unscanned (store.EndChunkLimit): a large repo
	// would otherwise hold the team's only scan slot for days. The file
	// order puts entry points first, so the cut takes the tail.
	MaxChunksPerRepo int
	// MaxCommentsPerPR is the finding comments one report PR holds: a team
	// cannot work through an unbounded PR. The findings over it wait for the
	// next PR, opened once this one is merged or declined, unless the repo
	// changed beyond the PR's marker file meanwhile: then the next scan
	// reports them.
	MaxCommentsPerPR int
	// ChunkTokens is the repository content per scan call.
	ChunkTokens int
	// CloneMaxBytes is the largest clone kept on disk; a repo over it is
	// skipped with a fixed status.
	CloneMaxBytes int64
}

// Config is the instance layer plus every resolved team.
type Config struct {
	Addr     string
	LogLevel string
	// DataDir holds the SQLite file and the clones.
	DataDir   string
	TeamsPath string
	// GitCAFile is a PEM bundle git trusts for https remotes in place of its
	// own store: the git binary ignores SSL_CERT_FILE, so a TLS-inspecting
	// proxy's CA reaches it only this way. Empty: git's own store.
	GitCAFile string
	// PublicURL is how the forges reach this instance, the webhook URLs'
	// base: https://<BACKEND_PUBLIC_FQDN>, no trailing slash. "" (no host
	// name set) leaves onboarding off.
	PublicURL string
	// AuthMode is who may see the status page: AuthNone or AuthOIDC, never
	// anything else after LoadEnv. The OIDC fields and SessionKey are set
	// with AuthOIDC only.
	AuthMode string
	// OIDCIssuer is the provider's https URL as configured, a trailing slash
	// kept: it must equal the discovery document's issuer exactly, and
	// Auth0's and Authentik's end in one.
	OIDCIssuer   string
	OIDCClientID string
	// OIDCClientSecret is never logged.
	OIDCClientSecret string
	// SessionKey is BACKEND_SESSION_SECRET's bytes, at least
	// MinSessionSecret; never logged.
	SessionKey []byte
	Scan       Scan
	// Teams are the enabled teams in file order; Disabled the rest by slug,
	// with the reason. A slug is in exactly one of the two.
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
	n, ok := parseNanoUSD(v)
	if !ok {
		r.Fail("%s: must be a positive amount in US dollars with at most 9 decimals, such as 3 or 2.50, got %q", name, v)
	}
	return n
}

// parseNanoUSD is s, a decimal dollar amount (usdRE), in nano USD; false
// for zero, a malformed amount or one past int64.
func parseNanoUSD(s string) (int64, bool) {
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

// loadAuth reads the auth mode and its variables into c. The OIDC variables
// set without the mode are a fault: the status page would show nothing while
// the environment looks set up for it. Only the mode's value is ever quoted: a secret
// may sit in the wrong variable.
func loadAuth(r *kitenv.Reader, c *Config) {
	c.AuthMode = r.String(EnvAuthMode, AuthNone)
	vars := []string{EnvOIDCIssuer, EnvOIDCClientID, EnvOIDCClientSecret, EnvSessionSecret}
	switch c.AuthMode {
	case AuthNone:
		for _, name := range vars {
			if r.String(name, "") != "" {
				r.Fail("%s: set but %s is not %s", name, EnvAuthMode, AuthOIDC)
			}
		}
		return
	case AuthOIDC:
	default:
		r.Fail("%s: must be %s or %s, got %q", EnvAuthMode, AuthNone, AuthOIDC, c.AuthMode)
		return
	}
	for _, name := range vars {
		if r.String(name, "") == "" {
			r.Fail("%s=%s requires %s", EnvAuthMode, AuthOIDC, name)
		}
	}
	if r.String(EnvPublicFQDN, "") == "" {
		r.Fail("%s=%s requires %s: the redirect URL is https://<fqdn>%s", EnvAuthMode, AuthOIDC, EnvPublicFQDN, OIDCCallbackPath)
	}
	if issuer := r.String(EnvOIDCIssuer, ""); issuer != "" {
		if u, err := url.Parse(issuer); err != nil || u.Scheme != "https" || u.Hostname() == "" {
			r.Fail("%s: must be an absolute https URL with a host", EnvOIDCIssuer)
		}
		c.OIDCIssuer = issuer
	}
	c.OIDCClientID = r.String(EnvOIDCClientID, "")
	c.OIDCClientSecret = r.String(EnvOIDCClientSecret, "")
	c.SessionKey = []byte(r.String(EnvSessionSecret, ""))
	if n := len(c.SessionKey); n > 0 && n < MinSessionSecret {
		r.Fail("%s: must be at least %d bytes", EnvSessionSecret, MinSessionSecret)
	}
}

// LoadEnv reads the instance layer from lookup (os.LookupEnv in production).
// Every fault is collected and reported at once.
func LoadEnv(lookup func(string) (string, bool)) (*Config, error) {
	r := kitenv.New(func(name string) string { v, _ := lookup(name); return v })
	c := &Config{
		Addr:      r.String(EnvAddr, DefaultAddr),
		LogLevel:  r.String(EnvLogLevel, "info"),
		DataDir:   r.String(EnvDataDir, DefaultDataDir),
		TeamsPath: r.String(EnvTeamsConfig, DefaultTeamsConfig),
		GitCAFile: r.String(EnvGitCAFile, ""),
		Scan: Scan{
			MaxCallsPerDay:   positive(r, EnvScanMaxCalls, DefaultScanMaxCalls),
			MaxReposPerDay:   positive(r, EnvScanMaxRepos, DefaultScanMaxRepos),
			MaxNanoUSDPerDay: dollars(r, EnvScanMaxUSD, DefaultScanMaxUSD),
			MaxChunksPerRepo: positive(r, EnvScanMaxChunks, DefaultScanMaxChunks),
			MaxCommentsPerPR: positive(r, EnvScanMaxComments, DefaultScanMaxComments),
			ChunkTokens:      positive(r, EnvScanChunkTokens, DefaultChunkTokens),
			CloneMaxBytes:    int64(positive(r, EnvCloneMaxBytes, DefaultCloneMaxBytes)),
		},
		Disabled: map[string]string{},
	}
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
		return nil, err
	}
	return c, nil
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

// Load is the instance env plus every team from BACKEND_TEAMS_CONFIG.
func Load(lookup func(string) (string, bool)) (*Config, error) {
	c, err := LoadEnv(lookup)
	if err != nil {
		return nil, err
	}
	teams, disabled, held, err := loadTeams(c.TeamsPath, lookup)
	if err != nil {
		return nil, err
	}
	c.Teams, c.Disabled, c.Held = teams, disabled, held
	return c, nil
}

// OSLookup is os.LookupEnv, the production lookup.
func OSLookup(name string) (string, bool) { return os.LookupEnv(name) }
