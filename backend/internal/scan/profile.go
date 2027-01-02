package scan

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/trick77/toolkit/llmwire"

	"github.com/trick77/maloney/internal/chunk"
	"github.com/trick77/maloney/internal/files"
	"github.com/trick77/maloney/internal/gitrepo"
	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/prompts"
)

// The repository profile is one call per repo and scan: which frameworks,
// how authentication and authorization are enforced, which central
// validators exist. Every scan and judge prompt of the scan carries it below
// the untrusted input line. It is context, never proof: a finding still
// needs its own quoted lines.

// ProfileSchemaName is the profile schema's name on the wire.
const ProfileSchemaName = "repository_profile"

// Caps on the profile, as the prompt and schema say: it is repository-derived
// text that sits in every later prompt of the scan.
const (
	MaxProfileList     = 10
	MaxProfileItem     = 100
	MaxProfileAuth     = 200
	MaxProfileRoutes   = 300
	MaxProfileNotes    = 500
	profileTierFiles   = 6  // most files picked per tier
	profileReadmeLines = 80 // the README's first lines, at most
	profileIndexDepth  = 1  // an index.(js|ts) counts as an entry point up to this many directories down
)

// profileReadme is the README read for the profile, at the repository root.
const profileReadme = "README.md"

// RepoProfile is the repository profile as the model described it, sanitised
// (ParseProfile): every string one line, capped, free of control characters
// and secret-like tokens.
type RepoProfile struct {
	Frameworks []string    `json:"frameworks"`
	Auth       ProfileAuth `json:"auth"`
	Validation []string    `json:"validation"`
	DataStores []string    `json:"data_stores"`
	Notes      string      `json:"notes"`
}

// ProfileAuth is how the repository authenticates and authorizes.
type ProfileAuth struct {
	Mechanism    string   `json:"mechanism"`
	EnforcedBy   []string `json:"enforced_by"`
	PublicRoutes string   `json:"public_routes"`
}

// SelectProfileFiles picks the files the profile call shows, deterministically,
// within budget tokens (as chunk.RenderedCost counts them under count), in
// this order: build and manifest files, security configuration by name, the
// plan's files that decide on access (files.File.Auth) in plan order, entry
// points by name (main.go, *Application.java, app.module.ts, …), the plan's
// entry points in plan order, and the root README.md's first profileReadmeLines
// lines last. Each other tier is sorted by depth, then path; each holds at most
// profileTierFiles files; a file is picked once. Every pick but the README
// is a file the scan reads at all (files.Classify), outside test and example
// code; the README is docs, which the plan leaves out, so it is read here.
// A file over the remaining budget is cut to its first lines that fit, with
// a note saying so; one that fits no line is passed over. A read that fails
// skips the file; a ctx error or a broken source (gitrepo.ErrReaderBroken)
// fails the pick.
func SelectProfileFiles(ctx context.Context, plan *files.Plan, src files.Source, budget int, count func(string) int) ([]ShownFile, error) {
	entries := slices.Clone(src.Entries())
	slices.SortFunc(entries, func(a, b gitrepo.Entry) int {
		return cmp.Or(cmp.Compare(strings.Count(a.Path, "/"), strings.Count(b.Path, "/")), cmp.Compare(a.Path, b.Path))
	})
	layout := files.NewLayout(entries)
	var picks []string
	seen := map[string]bool{}
	pick := func(paths []string) {
		n := 0
		for _, p := range paths {
			if n == profileTierFiles {
				return
			}
			if !seen[p] {
				seen[p] = true
				picks = append(picks, p)
				n++
			}
		}
	}
	tier := func(match func(p string) bool) []string {
		var out []string
		for _, e := range entries {
			if files.Classify(e, layout) == "" && !isTestPath(e.Path) && match(e.Path) {
				out = append(out, e.Path)
			}
		}
		return out
	}
	pick(tier(isManifest))
	pick(tier(isSecurityConfig))
	planned := func(match func(f files.File) bool) []string {
		var out []string
		if plan != nil {
			for _, f := range plan.Files {
				if match(f) && !isTestPath(f.Path) {
					out = append(out, f.Path)
				}
			}
		}
		return out
	}
	pick(planned(func(f files.File) bool { return f.Auth }))
	pick(tier(isEntryName))
	pick(planned(func(f files.File) bool { return f.EntryPoint }))

	cost := chunk.RenderedCost(count)
	used := 0
	var out []ShownFile
	add := func(p string, lines []string, total int) {
		f, t, ok := fitHead(p, lines, total, budget-used, cost, count)
		if ok {
			out = append(out, f)
			used += t
		}
	}
	// A file that cannot be read is passed over; a ctx that ended or a
	// source that answers no read any more would pass over every pick after
	// it, so it fails the pick.
	fatal := func(err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("profile files: %w", ctxErr)
		}
		if errors.Is(err, gitrepo.ErrReaderBroken) {
			return fmt.Errorf("profile files: %w", err)
		}
		return nil
	}
	for _, p := range picks {
		text, err := readText(ctx, src, p)
		if err != nil {
			if err := fatal(err); err != nil {
				return nil, err
			}
			continue
		}
		lines := splitLines(text)
		add(p, lines, len(lines))
	}
	if i := slices.IndexFunc(entries, func(e gitrepo.Entry) bool { return e.Path == profileReadme }); i >= 0 &&
		entries[i].Regular() && entries[i].Size <= files.MaxFileSize {
		text, err := readText(ctx, src, profileReadme)
		if err != nil {
			if err := fatal(err); err != nil {
				return nil, err
			}
		}
		if err == nil {
			lines := splitLines(text)
			add(profileReadme, lines[:min(len(lines), profileReadmeLines)], len(lines))
		}
	}
	return out, nil
}

// readText reads a file under files.MaxFileSize and decodes it as the scan
// does (files.Decode); a binary file is an error.
func readText(ctx context.Context, src files.Source, p string) (string, error) {
	b, err := src.Read(ctx, p, files.MaxFileSize)
	if err != nil {
		return "", err
	}
	text, ok := files.Decode(b)
	if !ok {
		return "", fmt.Errorf("read %q: %w", p, chunk.ErrBinary)
	}
	return text, nil
}

// manifestNames are build and manifest files by basename.
var manifestNames = map[string]bool{
	"pom.xml": true, "go.mod": true, "package.json": true, "pyproject.toml": true, "angular.json": true,
}

func isManifest(p string) bool {
	base := path.Base(p)
	return manifestNames[base] || strings.HasPrefix(base, "build.gradle") ||
		strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")
}

// securityWords mark security configuration by path, lowercased.
var securityWords = []string{"security", "auth", "middleware", "guard", "interceptor", "filter", "cors", "csrf"}

// springConfig is Spring's application configuration, any profile.
var springConfig = regexp.MustCompile(`^application[\w.-]*\.(?:ya?ml|properties)$`)

func isSecurityConfig(p string) bool {
	base := path.Base(p)
	if base == "settings.py" || springConfig.MatchString(base) {
		return true
	}
	lower := strings.ToLower(p)
	return slices.ContainsFunc(securityWords, func(w string) bool { return strings.Contains(lower, w) })
}

// entryNames are an application's entry points by basename.
var entryNames = map[string]bool{
	"main.go": true, "app.module.ts": true, "main.ts": true, "app.py": true, "manage.py": true, "urls.py": true,
	"server.js": true, "server.ts": true,
}

func isEntryName(p string) bool {
	base := path.Base(p)
	switch {
	case entryNames[base], strings.HasSuffix(base, "Application.java"), strings.HasSuffix(base, "Application.kt"):
		return true
	case base == "index.js" || base == "index.ts":
		return strings.Count(p, "/") <= profileIndexDepth
	}
	return false
}

// testDirs are directories of test and example code, lowercased.
var testDirs = map[string]bool{
	"test": true, "tests": true, "__tests__": true, "spec": true, "testdata": true, "fixtures": true,
	"example": true, "examples": true, "sample": true, "samples": true, "e2e": true,
}

// isTestPath reports test or example code by its path: such a file says how
// a test is wired, not how the application is.
func isTestPath(p string) bool {
	parts := strings.Split(strings.ToLower(p), "/")
	for _, d := range parts[:len(parts)-1] {
		if testDirs[d] {
			return true
		}
	}
	base := parts[len(parts)-1]
	// Java and Kotlin name a test class by its case: UserControllerTest,
	// AuthFilterTests.
	stem := strings.TrimSuffix(path.Base(p), path.Ext(p))
	return strings.HasPrefix(base, "test_") || strings.Contains(base, "_test.") || strings.Contains(base, ".test.") ||
		strings.Contains(base, ".spec.") || strings.HasSuffix(stem, "Test") || strings.HasSuffix(stem, "Tests")
}

// RenderProfilePrompt fills the profile template in one pass, so a file
// containing a placeholder stays literal. repo names what is described, e.g.
// "PROJ/repo @ <commit>".
func RenderProfilePrompt(template, repo string, shown []ShownFile) string {
	return strings.NewReplacer(
		prompts.ProfileRepo, repo,
		prompts.ProfileFiles, RenderShown(shown),
	).Replace(template)
}

// ProfileRequest is one profile call's input: the rendered prompt.
type ProfileRequest struct {
	Prompt string
}

// ProfileResult is one profile call. JSON is the sanitised profile as
// scans.repo_profile stores it, "" unless OutcomeOK. Err carries the failure
// behind any outcome but OK and Unparseable. Not fatal either way: the scan
// goes on with an empty profile.
type ProfileResult struct {
	Outcome llm.Outcome
	Profile RepoProfile
	JSON    string
	Cost    llm.CallCost
	Err     error
}

// Profile describes the repository: one call, a strict schema, no retry,
// the scan's system message.
func Profile(ctx context.Context, client Asker, req ProfileRequest) ProfileResult {
	content, cost, outcome, err := client.Ask(ctx, SystemMessage, req.Prompt, ProfileSchema())
	if outcome != llm.OutcomeOK {
		return ProfileResult{Outcome: outcome, Cost: cost, Err: err}
	}
	p, ok := ParseProfile(content)
	if !ok {
		return ProfileResult{Outcome: llm.OutcomeUnparseable, Cost: cost}
	}
	return ProfileResult{Outcome: llm.OutcomeOK, Profile: p, JSON: p.JSON(), Cost: cost}
}

// ProfileSchema is the profile's strict response schema. String lengths are
// capped by the prompt and the parser, not here: the schemas carry only
// keywords the scan schema has always sent.
func ProfileSchema() llm.Schema {
	text := map[string]any{"type": "string"}
	list := map[string]any{"type": "array", "maxItems": MaxProfileList, "items": text}
	return llm.Schema{
		Name: ProfileSchemaName,
		Schema: map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             []any{"frameworks", "auth", "validation", "data_stores", "notes"},
			"properties": map[string]any{
				"frameworks": list,
				"auth": map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"required":             []any{"mechanism", "enforced_by", "public_routes"},
					"properties": map[string]any{
						"mechanism":     text,
						"enforced_by":   list,
						"public_routes": text,
					},
				},
				"validation":  list,
				"data_stores": list,
				"notes":       text,
			},
		},
	}
}

// ParseProfile reads a profile answer, or a stored profile, and sanitises it:
// every string one line (control and format characters out, whitespace runs
// collapsed), cut to its cap, blank when secret-like (SecretLike); lists
// without blank or repeated entries, at most MaxProfileList. The object is
// cut out of a fenced or prose-wrapped answer first. An answer without a
// frameworks list is unparseable.
func ParseProfile(content string) (RepoProfile, bool) {
	obj, ok := llmwire.JSONObject(content)
	if !ok {
		return RepoProfile{}, false
	}
	var raw struct {
		Frameworks *[]string `json:"frameworks"`
		Auth       struct {
			Mechanism    string   `json:"mechanism"`
			EnforcedBy   []string `json:"enforced_by"`
			PublicRoutes string   `json:"public_routes"`
		} `json:"auth"`
		Validation []string `json:"validation"`
		DataStores []string `json:"data_stores"`
		Notes      string   `json:"notes"`
	}
	if json.Unmarshal([]byte(obj), &raw) != nil || raw.Frameworks == nil {
		return RepoProfile{}, false
	}
	return RepoProfile{
		Frameworks: profileList(*raw.Frameworks),
		Auth: ProfileAuth{
			Mechanism:    profileText(raw.Auth.Mechanism, MaxProfileAuth),
			EnforcedBy:   profileList(raw.Auth.EnforcedBy),
			PublicRoutes: profileText(raw.Auth.PublicRoutes, MaxProfileRoutes),
		},
		Validation: profileList(raw.Validation),
		DataStores: profileList(raw.DataStores),
		Notes:      profileText(raw.Notes, MaxProfileNotes),
	}, true
}

// profileText is one profile string, sanitised: hidden characters (isHidden)
// become spaces, whitespace runs collapse, the text is cut to n runes; a
// secret-like value is blanked whole.
func profileText(s string, n int) string {
	s = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if isHidden(r) || r == utf8.RuneError {
			return ' '
		}
		return r
	}, s)), " ")
	if utf8.RuneCountInString(s) > n {
		s = strings.TrimSpace(string([]rune(s)[:n]))
	}
	if SecretLike(s) {
		return ""
	}
	return s
}

// profileList is a profile list, sanitised: each entry as profileText at
// MaxProfileItem, blank and repeated ones out, at most MaxProfileList.
// Never nil, so the stored JSON says [].
func profileList(raw []string) []string {
	out := []string{}
	for _, s := range raw {
		if len(out) == MaxProfileList {
			break
		}
		if s = profileText(s, MaxProfileItem); s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// JSON is the profile as scans.repo_profile stores it; ParseProfile reads it
// back unchanged.
func (p RepoProfile) JSON() string {
	for _, l := range []*[]string{&p.Frameworks, &p.Auth.EnforcedBy, &p.Validation, &p.DataStores} {
		if *l == nil {
			*l = []string{}
		}
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(p)
	return strings.TrimSuffix(b.String(), "\n")
}

// profileLead is RenderProfile's first line: what the profile is, and is not.
const profileLead = "Context only, never evidence: an earlier pass summarised the repository's build, configuration and entry-point files."

// RenderProfile is the profile as the {scan_profile} and {judge_profile}
// blocks show it: one labelled line per field that has a value, list entries
// separated by "; ". "" for an empty profile, which leaves the block out.
// Values are sanitised again here, so a profile built by hand cannot start a
// line of its own either.
func RenderProfile(p RepoProfile) string {
	var lines []string
	line := func(label, value string) {
		if value != "" {
			lines = append(lines, label+": "+value)
		}
	}
	list := func(label string, values []string) {
		line(label, strings.Join(profileList(values), "; "))
	}
	list("Frameworks", p.Frameworks)
	line("Authentication", profileText(p.Auth.Mechanism, MaxProfileAuth))
	list("Enforced by", p.Auth.EnforcedBy)
	line("Public routes", profileText(p.Auth.PublicRoutes, MaxProfileRoutes))
	list("Validation", p.Validation)
	list("Data stores", p.DataStores)
	line("Notes", profileText(p.Notes, MaxProfileNotes))
	if len(lines) == 0 {
		return ""
	}
	return profileLead + "\n" + strings.Join(lines, "\n")
}
