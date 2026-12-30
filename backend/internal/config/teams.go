package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/trick77/toolkit/llmwire"
	"go.yaml.in/yaml/v3"

	"github.com/trick77/maloney/internal/llm"
)

// Lang is the language of the finding texts a team gets.
type Lang string

// The two languages maloney writes.
const (
	DE Lang = "de"
	EN Lang = "en"
)

// DefaultLang is a team's language when its block names none.
const DefaultLang = DE

// DefaultExcludeRepos are a team's exclude_repos when its block has no such
// key: deployment repos hold manifests, not application code. An explicit
// empty list scans them too.
func DefaultExcludeRepos() []string { return []string{"*-infra", "*_infra"} }

// Excluded reports whether a repo found through a whole-project claim is
// carved out by ExcludeRepos. Slugs compare without case, as Bitbucket does.
// A repo a team names itself is never asked: naming it wins.
func (t *Team) Excluded(slug string) bool {
	slug = strings.ToLower(slug)
	for _, glob := range t.ExcludeRepos {
		if ok, _ := path.Match(strings.ToLower(glob), slug); ok {
			return true
		}
	}
	return false
}

// HasRepo reports whether repos names slug. Slugs compare without case, as
// Bitbucket's do: teams.yaml's `Ledger`, a claim's `ledger` and the slug
// Bitbucket sends are one repo.
func HasRepo(repos []string, slug string) bool {
	return slices.ContainsFunc(repos, func(r string) bool { return strings.EqualFold(r, slug) })
}

// projectKeyRE is Bitbucket's project key format: a letter, then letters,
// digits and underscores. Personal projects (`~user`) are not supported.
var projectKeyRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,127}$`)

// repoSlugRE is a repo slug as Bitbucket makes them. The first character
// rules out `.` and `..`.
var repoSlugRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// ProjectKeyFormat and RepoSlugFormat describe the two formats in an error.
const (
	ProjectKeyFormat = "not a Bitbucket project key (a letter, then letters, digits or _; at most 128)"
	RepoSlugFormat   = "not a Bitbucket repo slug (a letter or digit, then letters, digits, ., _ or -; at most 128)"
)

// githubURL is a GitHub team's server: github.com alone is supported.
const githubURL = "https://github.com"

// ValidProjectKey reports whether key is a project key. Keys and slugs
// become URL path segments and claims, so nothing else gets through: a `/`
// or `..` would let Bitbucket resolve the path to another project than the
// one claimed.
func ValidProjectKey(key string) bool { return projectKeyRE.MatchString(key) }

// ValidRepoSlug reports whether slug is a repo slug, as ValidProjectKey.
func ValidRepoSlug(slug string) bool { return repoSlugRE.MatchString(slug) }

// githubOwnerRE and githubRepoRE are GitHub's owner and repository names.
var (
	githubOwnerRE = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	githubRepoRE  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

// DefaultReasoningEffort is a team's reasoning level when its block names
// none.
const DefaultReasoningEffort = "high"

// TeamSlugRE is the slug format; the webhook path segment, the DB key and
// the log field are all this string.
var TeamSlugRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// The kinds of forge a team can be on.
const (
	KindBitbucket = "bitbucket"
	KindGitHub    = "github"
)

// Forge is the server and the account one team's scans run as.
type Forge struct {
	// Kind is KindBitbucket or KindGitHub; "" counts as KindBitbucket.
	Kind string
	// BaseURL has no trailing slash, no userinfo, no query.
	BaseURL string
	Token   string
	// Username is the account's slug: the bot that opens the report PR and
	// answers on it. Not a secret, so written into teams.yaml as is.
	Username string
}

// ValidProject reports whether key is a project key on f (an owner on
// GitHub), for the reason ValidProjectKey gives.
func (f Forge) ValidProject(key string) bool {
	if f.Kind == KindGitHub {
		return githubOwnerRE.MatchString(key)
	}
	return ValidProjectKey(key)
}

// ValidRepo reports whether slug is a repository name on f. `.` and `..` are
// none on GitHub either, and would change the URL path they are put in.
func (f Forge) ValidRepo(slug string) bool {
	if f.Kind == KindGitHub {
		return githubRepoRE.MatchString(slug) && slug != "." && slug != ".."
	}
	return ValidRepoSlug(slug)
}

// NameFormats describe what ValidProject and ValidRepo ask for, for an error.
func (f Forge) NameFormats() (project, repo string) {
	if f.Kind == KindGitHub {
		return "not an owner name (a letter or digit, then letters, digits or -; at most 39)",
			"not a repository name (letters, digits, ., _ or -; at most 100)"
	}
	return ProjectKeyFormat, RepoSlugFormat
}

// WholeProjects reports whether a team on f can hold a whole project; a
// GitHub team names its repos one by one.
func (f Forge) WholeProjects() bool { return f.Kind != KindGitHub }

// ProjectNoun is what f calls the thing that holds repositories, for a page.
func (f Forge) ProjectNoun() string {
	if f.Kind == KindGitHub {
		return "GitHub owner"
	}
	return "Bitbucket project"
}

// PRURL is a pull request's page on f, each path segment escaped, without a
// client or a token; "" when f.BaseURL is no absolute URL. Userinfo, query
// and fragment of the base URL are dropped.
func (f Forge) PRURL(project, repo string, id int) string {
	u, err := url.Parse(strings.TrimSuffix(f.BaseURL, "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment = nil, "", false, ""
	project, repo = url.PathEscape(project), url.PathEscape(repo)
	page := fmt.Sprintf("/projects/%s/repos/%s/pull-requests/%d/overview", project, repo, id)
	if f.Kind == KindGitHub {
		page = fmt.Sprintf("/%s/%s/pull/%d", project, repo, id)
	}
	u.RawPath = u.EscapedPath() + page
	// The escapes come from url.PathEscape, so unescaping cannot fail.
	u.Path, _ = url.PathUnescape(u.RawPath)
	return u.String()
}

// ProjectScope is a project a team owns on its forge, optionally narrowed to
// some repos (nil = the whole project). Team.Projects is nil for a team whose
// block has no projects key: it holds only its claims.
type ProjectScope struct {
	Key   string
	Repos []string
}

// Team is a fully resolved team: secrets read, defaults applied.
type Team struct {
	Slug     string
	Projects []ProjectScope
	// ExcludeRepos are repo slug globs carved out of a whole-project claim.
	ExcludeRepos  []string
	Forge         Forge
	WebhookSecret string
	// Model is an llmwire profile id.
	Model string
	// APIKey is the team's own key on the LLM gateway, read from the
	// variable api_key_env names; "" when the block names none, and then
	// llmwire's own environment resolution supplies the key. A secret: never
	// logged.
	APIKey string
	// ReasoningEffort is the reasoning level every model call asks for.
	ReasoningEffort string
	Language        Lang
	// SecurityScan is the daily scan switch, off unless the block sets it.
	SecurityScan bool
	// ScanOnly: the team's findings are shown on the status page only, and
	// nothing is ever written to its forge: no report PR, no comment, no
	// webhook. True in github mode, where a PR comment on a public repository
	// would show everyone a flaw before it is fixed; false for every
	// teams.yaml team.
	ScanOnly bool
}

// TeamsFileError means teams.yaml as a whole is unusable and startup aborts.
type TeamsFileError struct{ Msg string }

func (e *TeamsFileError) Error() string { return e.Msg }

// TeamError means one team's block is unusable and that team is disabled.
type TeamError struct{ Msg string }

func (e *TeamError) Error() string { return e.Msg }

func fileErrorf(format string, args ...any) error {
	return &TeamsFileError{Msg: fmt.Sprintf(format, args...)}
}

func teamErrorf(format string, args ...any) error {
	return &TeamError{Msg: fmt.Sprintf(format, args...)}
}

// readTeamsFile parses teams.yaml into raw block nodes.
func readTeamsFile(path string) ([]*yaml.Node, error) {
	blocks, err := readYAMLList("teams file", path, "teams", EnvTeamsConfig)
	if err != nil {
		return nil, &TeamsFileError{Msg: err.Error()}
	}
	return blocks, nil
}

// readYAMLList is the entries of a file whose one top-level key holds a
// non-empty list of mappings. what names the file in an error and envName the
// variable that sets its path.
func readYAMLList(what, path, key, envName string) ([]*yaml.Node, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: operator configuration, not request data
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%s %s not found: set %s to its path", what, path, envName)
		}
		// e.g. a directory: a compose bind mount of a missing host file
		// creates a directory in its place.
		return nil, fmt.Errorf("%s %s cannot be read: %w", what, path, err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s %s is not valid YAML: %w", what, path, err)
	}
	root := &doc
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = root.Content[0]
	}
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s %s must be a mapping with a top-level `%s:` list", what, path, key)
	}
	var e blockErrors
	e.checkKeys(root, "", key)
	if len(e.list) > 0 {
		return nil, fmt.Errorf("%s %s: %s", what, path, strings.Join(e.list, "; "))
	}
	list := mappingGet(root, key)
	if list == nil {
		return nil, fmt.Errorf("%s %s must be a mapping with a top-level `%s:` list", what, path, key)
	}
	if list.Kind != yaml.SequenceNode || len(list.Content) == 0 {
		return nil, fmt.Errorf("%s %s: `%s:` must be a non-empty list", what, path, key)
	}
	for i, item := range list.Content {
		if item.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("%s %s: %s[%d] must be a mapping", what, path, key, i)
		}
	}
	return list.Content, nil
}

func mappingGet(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// rawScalar is the block's value under key as written, "" when absent or not
// a scalar. The slug is read this way so a team failing validation is still
// logged under its own name, when that name is a slug.
func rawScalar(block *yaml.Node, key string) string {
	n := mappingGet(block, key)
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

// LoadTeams resolves every team in the file: the enabled teams in file
// order, and the disabled ones by slug with the reason. Every disabled team
// is logged as team_disabled with its team and reason.
func LoadTeams(path string, lookup func(string) (string, bool)) ([]*Team, map[string]string, error) {
	teams, disabled, _, err := loadTeams(path, lookup, true)
	return teams, disabled, err
}

// loadTeams is LoadTeams plus what each disabled block still holds
// (HeldBy), in file order; without modelKeys as ResolveTeam.
func loadTeams(path string, lookup func(string) (string, bool), modelKeys bool) ([]*Team, map[string]string, []*Team, error) {
	blocks, err := readTeamsFile(path)
	if err != nil {
		return nil, nil, nil, err
	}
	counts := map[string]int{}
	for _, b := range blocks {
		if s := rawScalar(b, "slug"); s != "" {
			counts[s]++
		}
	}
	var dupes []string
	for s, n := range counts {
		if n > 1 {
			dupes = append(dupes, s)
		}
	}
	if len(dupes) > 0 {
		sort.Strings(dupes)
		return nil, nil, nil, fileErrorf("teams file %s: duplicate slug(s) %v", path, dupes)
	}

	var enabled, held []*Team
	disabled := map[string]string{}
	var disabledOrder []string
	for i, b := range blocks {
		// A slug off the format is not repeated: the log line and the status
		// page name the block by position instead.
		slug := rawScalar(b, "slug")
		if !TeamSlugRE.MatchString(slug) {
			slug = fmt.Sprintf("teams[%d]", i)
		}
		team, err := ResolveTeam(b, lookup, modelKeys)
		if err != nil {
			disabled[slug] = err.Error()
			disabledOrder = append(disabledOrder, slug)
			if h := HeldBy(b, slug); h != nil {
				held = append(held, h)
			}
			continue
		}
		enabled = append(enabled, team)
	}
	if err := checkOverlap(enabled); err != nil {
		return nil, nil, nil, fileErrorf("teams file %s: %v", path, err)
	}
	for _, slug := range disabledOrder {
		slog.Error("team_disabled", "team", slug, "reason", disabled[slug])
	}
	return enabled, disabled, held, nil
}

// HeldBy is what a block that failed validation still holds, as a Team with
// only Slug, Projects and Forge's Kind and BaseURL set; nil when it holds
// nothing.
// A team disabled for, say, an unset token variable keeps its projects: were
// they free while it is down, another team could claim them, and once the
// block is repaired the boot check would refuse the overlap.
//
// Only what parses is kept: the server must pass the same check as an enabled
// team's (claims are compared by server), each project key and repo slug its
// format check. A scope with a bad key, or whose repos list does not parse
// or keeps no valid slug, is dropped, never widened to the whole project. A
// block whose server or projects do not parse at all holds nothing: there is
// no server or key to hold, so another team can claim those until it is
// fixed.
func HeldBy(block *yaml.Node, slug string) *Team {
	fg, ok := heldForge(block)
	if !ok {
		return nil
	}
	pn := mappingGet(block, "projects")
	if pn == nil || pn.Kind != yaml.SequenceNode {
		return nil
	}
	var scopes []ProjectScope
	for _, item := range pn.Content {
		if item.Kind != yaml.MappingNode {
			continue
		}
		key := strings.TrimSpace(rawScalar(item, "key"))
		if !fg.ValidProject(key) {
			continue
		}
		rn := mappingGet(item, "repos")
		if rn == nil {
			scopes = append(scopes, ProjectScope{Key: key})
			continue
		}
		var raw []string
		if rn.Kind != yaml.SequenceNode || rn.Decode(&raw) != nil {
			continue
		}
		var repos []string
		for _, r := range raw {
			if r = strings.TrimSpace(r); fg.ValidRepo(r) {
				repos = append(repos, r)
			}
		}
		if len(repos) > 0 {
			scopes = append(scopes, ProjectScope{Key: key, Repos: repos})
		}
	}
	if len(scopes) == 0 {
		return nil
	}
	return &Team{Slug: slug, Projects: scopes, Forge: fg}
}

// heldForge is the server a block names, false when it names none or one that
// does not parse. A block with a `github:` key has none either: whether its
// projects are Bitbucket's keys or GitHub's owners is anyone's guess.
func heldForge(block *yaml.Node) (Forge, bool) {
	bb := mappingGet(block, KindBitbucket)
	if bb == nil || bb.Kind != yaml.MappingNode || mappingGet(block, KindGitHub) != nil {
		return Forge{}, false
	}
	base, err := baseURL(strings.TrimSpace(rawScalar(bb, "url")))
	return Forge{Kind: KindBitbucket, BaseURL: base}, err == nil
}

// checkOverlap refuses two teams claiming the same repo on the same server:
// both would scan it and open a report PR in it, and a mute answered in one
// PR would not reach the other. The fault has no single owner, so it is the
// file's.
func checkOverlap(teams []*Team) error {
	for i, a := range teams {
		for _, b := range teams[i+1:] {
			if a.Forge.BaseURL != b.Forge.BaseURL {
				continue
			}
			for _, pa := range a.Projects {
				for _, pb := range b.Projects {
					if what := overlap(pa, pb); what != "" {
						return fmt.Errorf("teams %s and %s both claim %s", a.Slug, b.Slug, what)
					}
				}
			}
		}
	}
	return nil
}

// overlap names what two scopes share, "" for nothing. Project keys and repo
// slugs compare case-insensitively, as the forges' do.
func overlap(a, b ProjectScope) string {
	if !strings.EqualFold(a.Key, b.Key) {
		return ""
	}
	switch {
	case a.Repos == nil || b.Repos == nil:
		return "project " + a.Key
	default:
		for _, r := range a.Repos {
			if HasRepo(b.Repos, r) {
				return a.Key + "/" + r
			}
		}
	}
	return ""
}

// --- block validation --------------------------------------------------------
//
// Strict: an unknown or duplicate key disables the team, so a knob in the
// wrong place or a typo is loud rather than silently ignored.

type teamBlock struct {
	slug             string
	projects         []ProjectScope
	excludeRepos     []string
	bitbucketURL     string
	tokenEnv         string
	username         string
	webhookSecretEnv string
	model            string
	apiKeyEnv        string
	reasoningEffort  string
	language         Lang
	securityScan     bool
}

type blockErrors struct{ list []string }

func (b *blockErrors) add(path, msg string) { b.list = append(b.list, path+": "+msg) }

// checkKeys refuses unknown and duplicate keys under path. yaml.v3 keeps a
// duplicate mapping key in the node tree without complaint; left alone, one
// occurrence would silently win.
func (b *blockErrors) checkKeys(m *yaml.Node, path string, allowed ...string) {
	seen := map[string]bool{}
	for i := 0; i+1 < len(m.Content); i += 2 {
		k := m.Content[i].Value
		switch {
		case seen[k]:
			b.add(joinPath(path, k), "Duplicate key")
		case !slices.Contains(allowed, k):
			b.add(joinPath(path, k), "Extra inputs are not permitted")
		}
		seen[k] = true
	}
}

func joinPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// scalar is the key's scalar value; a missing required key or a non-scalar
// is an error.
func (b *blockErrors) scalar(m *yaml.Node, path, key string, required bool) (string, bool) {
	n := mappingGet(m, key)
	if n == nil {
		if required {
			b.add(joinPath(path, key), "Field required")
		}
		return "", false
	}
	if n.Kind != yaml.ScalarNode {
		b.add(joinPath(path, key), "Input should be a valid string")
		return "", false
	}
	return n.Value, true
}

// nonEmpty is a required scalar that must not be blank, trimmed.
func (b *blockErrors) nonEmpty(m *yaml.Node, path, key string) string {
	v, ok := b.scalar(m, path, key, true)
	if !ok {
		return ""
	}
	v = strings.TrimSpace(v)
	if v == "" {
		b.add(joinPath(path, key), "Value error, must be non-empty")
	}
	return v
}

// stringList is the key's list of strings, nil when absent; blank entries
// are an error, not dropped.
func (b *blockErrors) stringList(m *yaml.Node, path, key string) []string {
	n := mappingGet(m, key)
	if n == nil {
		return nil
	}
	var v []string
	if n.Kind != yaml.SequenceNode || n.Decode(&v) != nil {
		b.add(joinPath(path, key), "Input should be a valid list")
		return nil
	}
	out := make([]string, 0, len(v))
	for i, s := range v {
		s = strings.TrimSpace(s)
		if s == "" {
			b.add(fmt.Sprintf("%s.%d", joinPath(path, key), i), "Value error, must be non-empty")
			continue
		}
		out = append(out, s)
	}
	return out
}

// mapping is the required mapping under key, nil when it is faulty.
func (b *blockErrors) mapping(m *yaml.Node, key string) *yaml.Node {
	n := mappingGet(m, key)
	if n == nil {
		b.add(key, "Field required")
		return nil
	}
	if n.Kind != yaml.MappingNode {
		b.add(key, "Input should be a valid dictionary")
		return nil
	}
	return n
}

func parseBlock(m *yaml.Node) (*teamBlock, error) {
	// The one reason, alone: the rest of such a block follows GitHub's rules,
	// and Bitbucket's would only add faults that are none.
	if mappingGet(m, KindGitHub) != nil {
		return nil, teamErrorf("github: GitHub repositories need %s=%s and are listed in the file %s names",
			EnvMode, ModeGitHub, EnvReposConfig)
	}
	var e blockErrors
	tb := &teamBlock{language: DefaultLang, reasoningEffort: DefaultReasoningEffort}
	e.checkKeys(m, "", "slug", "projects", "exclude_repos", KindBitbucket, "webhook_secret_env",
		"model", "api_key_env", "reasoning_effort", "language", "security_scan")

	if slug, ok := e.scalar(m, "", "slug", true); ok {
		if !TeamSlugRE.MatchString(slug) {
			e.add("slug", "Value error, slug must match "+TeamSlugRE.String())
		}
		tb.slug = slug
	}

	tb.projects = e.projects(m)
	tb.excludeRepos = e.stringList(m, "", "exclude_repos")
	for i, glob := range tb.excludeRepos {
		if _, err := path.Match(glob, ""); err != nil {
			e.add(fmt.Sprintf("exclude_repos.%d", i), "Value error, not a valid glob")
		}
	}

	if fb := e.mapping(m, KindBitbucket); fb != nil {
		e.checkKeys(fb, KindBitbucket, "url", "token_env", "username")
		tb.bitbucketURL = e.nonEmpty(fb, KindBitbucket, "url")
		tb.tokenEnv = e.nonEmpty(fb, KindBitbucket, "token_env")
		tb.username = e.nonEmpty(fb, KindBitbucket, "username")
	}
	tb.webhookSecretEnv = e.nonEmpty(m, "", "webhook_secret_env")
	tb.model = e.nonEmpty(m, "", "model")
	if mappingGet(m, "api_key_env") != nil {
		tb.apiKeyEnv = e.nonEmpty(m, "", "api_key_env")
	}
	if mappingGet(m, "reasoning_effort") != nil {
		tb.reasoningEffort = parseEffort(e.nonEmpty(m, "", "reasoning_effort"))
	}

	if v, ok := e.scalar(m, "", "language", false); ok {
		switch l := Lang(strings.ToLower(strings.TrimSpace(v))); l {
		case DE, EN:
			tb.language = l
		default:
			e.add("language", "Input should be 'de' or 'en'")
		}
	}
	if n := mappingGet(m, "security_scan"); n != nil {
		if n.Kind != yaml.ScalarNode || n.Decode(&tb.securityScan) != nil {
			e.add("security_scan", "Input should be a valid boolean")
		}
	}

	if len(e.list) > 0 {
		return nil, &TeamError{Msg: strings.Join(e.list, "; ")}
	}
	return tb, nil
}

// projects parses the optional projects list. Without the key the team has
// no projects of its own and holds only what it claims through POST
// /onboard; an empty list is refused, since it reads as a mistake rather
// than as "claims only".
func (b *blockErrors) projects(m *yaml.Node) []ProjectScope {
	pn := mappingGet(m, "projects")
	if pn == nil {
		return nil
	}
	if pn.Kind != yaml.SequenceNode {
		b.add("projects", "Input should be a valid list")
		return nil
	}
	if len(pn.Content) == 0 {
		b.add("projects", "Value error, must list at least one project")
		return nil
	}
	out := []ProjectScope{}
	for i, item := range pn.Content {
		path := fmt.Sprintf("projects.%d", i)
		if item.Kind != yaml.MappingNode {
			b.add(path, "Input should be a valid dictionary")
			continue
		}
		b.checkKeys(item, path, "key", "repos")
		scope := ProjectScope{Key: b.nonEmpty(item, path, "key")}
		if scope.Key != "" && !ValidProjectKey(scope.Key) {
			b.add(path+".key", "Value error, "+ProjectKeyFormat)
		}
		if repos := b.stringList(item, path, "repos"); repos != nil {
			if len(repos) == 0 {
				b.add(path+".repos", "Value error, repos must list at least one slug when present")
			}
			for j, r := range repos {
				if !ValidRepoSlug(r) {
					b.add(fmt.Sprintf("%s.repos.%d", path, j), "Value error, "+RepoSlugFormat)
				}
			}
			scope.Repos = repos
		}
		out = append(out, scope)
	}
	return out
}

// baseURL validates the Bitbucket base URL: http(s), a host, nothing that
// would carry a credential or change the path the API is joined onto.
func baseURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", teamErrorf("bitbucket.url: not a URL")
	}
	switch {
	case u.Scheme != "https" && u.Scheme != "http":
		return "", teamErrorf("bitbucket.url: scheme must be http or https")
	case u.Host == "":
		return "", teamErrorf("bitbucket.url: host required")
	case u.User != nil:
		return "", teamErrorf("bitbucket.url: must not carry userinfo")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return "", teamErrorf("bitbucket.url: must not carry a query or fragment")
	}
	return strings.TrimRight(raw, "/"), nil
}

// envNameRE is a variable name; anything else in a *_env key is refused.
var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// quotableEnvRE is a name conventional enough to be quoted in an error.
// A mixed-case token without `+` or `/` passes envNameRE; it does not pass
// this.
var quotableEnvRE = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)

// secretFromEnv resolves a *_env reference. Unset or blank is refused: an
// empty token or webhook secret is a misconfiguration, never a value.
//
// The reason reaches the log and the status page, and the value may be the
// secret itself, pasted in place of the name: one that is no variable name
// is refused unquoted, and only an upper-case name is ever quoted.
func secretFromEnv(field, variable string, lookup func(string) (string, bool)) (string, error) {
	if !envNameRE.MatchString(variable) {
		return "", teamErrorf("%s: the value is not a variable name; name the environment variable that holds the secret", field)
	}
	named := "the environment variable named there"
	if quotableEnvRE.MatchString(variable) {
		named = "environment variable " + variable
	}
	value, ok := lookup(variable)
	if !ok {
		return "", teamErrorf("%s: %s is not set", field, named)
	}
	if strings.TrimSpace(value) == "" {
		return "", teamErrorf("%s: %s is empty", field, named)
	}
	return value, nil
}

// parseEffort is a reasoning level as the model profiles spell them.
func parseEffort(v string) string { return strings.ToLower(v) }

// checkModel checks the profile and the level against llmwire's registry, no
// network. Whether the model is routed through the gateway is the
// environment's, read when the client is built (llm.New).
func checkModel(model, effort string) error {
	_, err := llm.CheckProfile(llmwire.Default(), model, effort)
	return err
}

// ResolveTeam turns one raw block into a Team with its secrets read. Any
// fault is a TeamError; the caller disables the team and goes on. Without
// modelKeys the variable of api_key_env is not looked up and APIKey stays "".
func ResolveTeam(block *yaml.Node, lookup func(string) (string, bool), modelKeys bool) (*Team, error) {
	tb, err := parseBlock(block)
	if err != nil {
		return nil, err
	}
	base, err := baseURL(tb.bitbucketURL)
	if err != nil {
		return nil, err
	}
	token, err := secretFromEnv("bitbucket.token_env", tb.tokenEnv, lookup)
	if err != nil {
		return nil, err
	}
	webhookSecret, err := secretFromEnv("webhook_secret_env", tb.webhookSecretEnv, lookup)
	if err != nil {
		return nil, err
	}
	if err := checkModel(tb.model, tb.reasoningEffort); err != nil {
		return nil, teamErrorf("model: %v", err)
	}
	var apiKey string
	if modelKeys && tb.apiKeyEnv != "" {
		if apiKey, err = secretFromEnv("api_key_env", tb.apiKeyEnv, lookup); err != nil {
			return nil, err
		}
	}
	exclude := tb.excludeRepos
	if exclude == nil {
		exclude = DefaultExcludeRepos()
	}
	return &Team{
		Slug:            tb.slug,
		Projects:        tb.projects,
		ExcludeRepos:    exclude,
		Forge:           Forge{Kind: KindBitbucket, BaseURL: base, Token: token, Username: tb.username},
		WebhookSecret:   webhookSecret,
		Model:           tb.model,
		APIKey:          apiKey,
		ReasoningEffort: tb.reasoningEffort,
		Language:        tb.language,
		SecurityScan:    tb.securityScan,
	}, nil
}
