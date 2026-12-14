package fakes

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/trick77/maloney/internal/gitrepo/gittest"
)

// errNoBranch is a branch that does not exist; errExists one that does.
var (
	errNoBranch = errors.New("no such branch")
	errExists   = errors.New("already exists")
	errMoved    = errors.New("branch moved past the source commit")
)

// git runs git against a bare repository.
func (s *Server) gitIn(dir string, stdin []byte, env []string, args ...string) (string, error) {
	return gittest.Run(s.git, dir, stdin, env, args...)
}

// seed creates the seed's bare repository with one commit on main holding
// its files, and registers it. A repository already on disk is kept as is.
func (s *Server) seed(sd Seed) error {
	dir := filepath.Join(s.opt.Dir, strings.ToLower(sd.Project), sd.Slug+".git")
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(dir), 0o750); err != nil {
			return err
		}
		if _, err := s.gitIn(filepath.Dir(dir), nil, nil, "init", "-q", "--bare", "-b", "main", dir); err != nil {
			return err
		}
		if _, err := s.commitFiles(dir, "main", "", sd.Files, "initial commit", true); err != nil {
			return fmt.Errorf("seed %s/%s: %w", sd.Project, sd.Slug, err)
		}
	} else if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.findProject(sd.Project)
	if p == nil {
		p = &project{key: sd.Project}
		s.projects = append(s.projects, p)
	}
	s.nextRepo++
	p.repos = append(p.repos, &repo{id: s.nextRepo, project: sd.Project, slug: sd.Slug, dir: dir})
	return nil
}

// head is the commit branch points at; errNoBranch when it does not exist.
func (s *Server) head(dir, branch string) (string, error) {
	out, err := s.gitIn(dir, nil, nil, "for-each-ref", "--format=%(objectname)", "refs/heads/"+branch)
	if err != nil {
		return "", err
	}
	if out == "" {
		return "", errNoBranch
	}
	return out, nil
}

// branches are the repo's branches by name with their head commits, in
// ref order.
func (s *Server) branches(dir string) ([][2]string, error) {
	out, err := s.gitIn(dir, nil, nil, "for-each-ref", "--format=%(refname:lstrip=2) %(objectname)", "refs/heads/")
	if err != nil {
		return nil, err
	}
	var bs [][2]string
	for _, line := range strings.Split(out, "\n") {
		if name, commit, ok := strings.Cut(line, " "); ok {
			bs = append(bs, [2]string{name, commit})
		}
	}
	return bs, nil
}

// createBranch points a new branch at commit.
func (s *Server) createBranch(dir, name, commit string) error {
	s.gitMu.Lock()
	defer s.gitMu.Unlock()
	if _, err := s.head(dir, name); err == nil {
		return errExists
	}
	full, err := s.gitIn(dir, nil, nil, "rev-parse", "--verify", "-q", commit+"^{commit}")
	if err != nil {
		return fmt.Errorf("start point %q: %w", commit, errNoBranch)
	}
	_, err = s.gitIn(dir, nil, nil, "update-ref", "refs/heads/"+name, full, "")
	return err
}

// deleteBranch removes a branch; errNoBranch when it does not exist.
func (s *Server) deleteBranch(dir, name string) error {
	s.gitMu.Lock()
	defer s.gitMu.Unlock()
	if _, err := s.head(dir, name); err != nil {
		return err
	}
	_, err := s.gitIn(dir, nil, nil, "update-ref", "-d", "refs/heads/"+name)
	return err
}

// commitFiles commits files (path to body) on branch over its head and
// returns the new commit. source, when set, must be the branch's head
// (errMoved otherwise); a path already on the branch needs it, as
// Bitbucket's file edit does. create makes the branch from nothing.
func (s *Server) commitFiles(dir, branch, source string, files map[string][]byte, message string, create bool) (string, error) {
	s.gitMu.Lock()
	defer s.gitMu.Unlock()
	parent, err := s.head(dir, branch)
	switch {
	case errors.Is(err, errNoBranch) && create:
		parent = ""
	case err != nil:
		return "", err
	case source != "" && source != parent:
		return "", errMoved
	}
	index := filepath.Join(dir, "fakes-index")
	defer func() { _ = os.Remove(index) }()
	env := []string{"GIT_INDEX_FILE=" + index}
	if parent != "" {
		if _, err := s.gitIn(dir, nil, env, "read-tree", parent); err != nil {
			return "", err
		}
	}
	for path, body := range files {
		if parent != "" && source == "" {
			if out, _ := s.gitIn(dir, nil, env, "ls-files", "--", path); out != "" {
				return "", fmt.Errorf("%s: %w: a change needs sourceCommitId", path, errExists)
			}
		}
		blob, err := s.gitIn(dir, body, nil, "hash-object", "-w", "--stdin")
		if err != nil {
			return "", err
		}
		if _, err := s.gitIn(dir, nil, env, "update-index", "--add", "--cacheinfo", "100644,"+blob+","+path); err != nil {
			return "", err
		}
	}
	tree, err := s.gitIn(dir, nil, env, "write-tree")
	if err != nil {
		return "", err
	}
	args := []string{"commit-tree", tree, "-m", message}
	if parent != "" {
		args = append(args, "-p", parent)
	}
	commit, err := s.gitIn(dir, nil, nil, args...)
	if err != nil {
		return "", err
	}
	if _, err := s.gitIn(dir, nil, nil, "update-ref", "refs/heads/"+branch, commit, parent); err != nil {
		return "", err
	}
	return commit, nil
}

// Commit commits body at path on the repo's main branch, over whatever is
// there, and returns the new head: a push someone made.
func (s *Server) Commit(projectKey, slug, path string, body []byte) (string, error) {
	s.mu.Lock()
	rp := s.findRepo(projectKey, slug)
	s.mu.Unlock()
	if rp == nil {
		return "", fmt.Errorf("%s/%s: no such repository", projectKey, slug)
	}
	head, err := s.head(rp.dir, "main")
	if err != nil {
		return "", err
	}
	return s.commitFiles(rp.dir, "main", head, map[string][]byte{path: body}, "change "+path, false)
}
