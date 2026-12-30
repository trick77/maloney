package config

import (
	"fmt"
	"strings"

	kitenv "github.com/trick77/ship/kit/env"
)

// GitHubTeamSlug is the slug of the one implicit team of the github mode. It
// is permanent: the DB key of every row and the clone directory are this
// string, so another value would orphan the findings of every install.
const GitHubTeamSlug = "github"

// loadGitHubTeam reads the implicit team's settings, everything but its
// repositories. Faults go to r, so they are reported with the rest of the
// environment's.
func loadGitHubTeam(r *kitenv.Reader) *Team {
	t := &Team{
		Slug: GitHubTeamSlug,
		Forge: Forge{
			Kind:    KindGitHub,
			BaseURL: githubURL,
			Token:   r.Required(EnvGitHubToken),
		},
		Model:           r.Required(EnvLLMModel),
		APIKey:          r.String(EnvLLMAPIKey, ""),
		ReasoningEffort: parseEffort(r.String(EnvLLMReasoningEffort, DefaultReasoningEffort)),
		SecurityScan:    true,
		ScanOnly:        true,
	}
	if t.Model != "" {
		if err := checkModel(t.Model, t.ReasoningEffort); err != nil {
			r.Fail("%s, %s: %v", EnvLLMModel, EnvLLMReasoningEffort, err)
		}
	}
	return t
}

// loadRepos reads the repository list at path: the repos grouped by owner,
// in file order. Any fault is the file's, and every fault of the entries is
// reported at once.
func loadRepos(path string) ([]ProjectScope, error) {
	items, err := readYAMLList("repos file", path, "repositories", EnvReposConfig)
	if err != nil {
		return nil, err
	}
	var (
		e      blockErrors
		scopes []ProjectScope
		fg     = Forge{Kind: KindGitHub}
		seen   = map[string]bool{}
	)
	ownerFormat, repoFormat := fg.NameFormats()
	for i, item := range items {
		at := fmt.Sprintf("repositories.%d", i)
		e.checkKeys(item, at, "repo")
		full := e.nonEmpty(item, at, "repo")
		if full == "" {
			continue
		}
		// A bad value is not quoted: a clone URL pasted here can carry a token.
		owner, name, ok := strings.Cut(full, "/")
		switch {
		case !ok || strings.Contains(name, "/"):
			e.add(at+".repo", "Value error, not owner/name")
			continue
		case !fg.ValidProject(owner):
			e.add(at+".repo", "Value error, the part before the / is "+ownerFormat)
			continue
		case !fg.ValidRepo(name):
			e.add(at+".repo", "Value error, the part after the / is "+repoFormat)
			continue
		}
		// GitHub's names ignore case.
		key := strings.ToLower(full)
		if seen[key] {
			e.add(at+".repo", fmt.Sprintf("Value error, %s is listed twice", full))
			continue
		}
		seen[key] = true
		scopes = addRepo(scopes, owner, name)
	}
	if len(e.list) > 0 {
		return nil, fmt.Errorf("repos file %s: %s", path, strings.Join(e.list, "; "))
	}
	return scopes, nil
}

// addRepo appends owner/name to its owner's scope, a new one for an owner not
// seen yet. Two spellings of one owner are one scope, under the first.
func addRepo(scopes []ProjectScope, owner, name string) []ProjectScope {
	for i := range scopes {
		if strings.EqualFold(scopes[i].Key, owner) {
			scopes[i].Repos = append(scopes[i].Repos, name)
			return scopes
		}
	}
	return append(scopes, ProjectScope{Key: owner, Repos: []string{name}})
}
