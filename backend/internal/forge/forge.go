// Package forge is what a code forge is to maloney: the types and interfaces
// a team's scan, its report PR, its webhook and its onboarding run on. It
// names no client package; each forge's client implements it.
package forge

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/trick77/maloney/internal/config"
)

// MarkerDir holds the report PRs' marker files, on a repo's default branch
// once a report PR is merged.
const MarkerDir = ".maloney/"

// WebhookPath starts the route of every team's webhook.
const WebhookPath = "/webhooks/"

// The states of a pull request, as Client.PRState and Event.State name them.
const (
	PROpen     = "OPEN"
	PRMerged   = "MERGED"
	PRDeclined = "DECLINED"
	PRDeleted  = "DELETED"
)

// Repo is a repository as the project listing and the repo lookup return it.
type Repo struct {
	ID       int
	Slug     string
	Project  string
	Archived bool
	// CloneURL is the repository for git over HTTP(S), as the forge names it
	// (never one built here: a context path or a proxy rewrites it), without
	// userinfo: auth goes in a header. Empty when the forge names no HTTP
	// clone URL.
	CloneURL string
}

// NewPR is a pull request to open between two branches of one repository.
// Branches are bare names, not ref ids.
type NewPR struct {
	Title, Description, FromBranch, ToBranch string
	// Reviewers are user names; none asks for no reviewer.
	Reviewers []string
}

// StatusError is a non-2xx response. Callers branch on Status: 404 means a PR
// or branch is gone, 401/403 means the token lacks rights, 409 is a conflict
// (branch exists, branch moved past the source commit).
type StatusError struct {
	Method string
	Path   string
	Status int
	Body   string
}

func (e *StatusError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("%s %s: HTTP %d", e.Method, e.Path, e.Status)
	}
	return fmt.Sprintf("%s %s: HTTP %d: %s", e.Method, e.Path, e.Status, e.Body)
}

// Status returns the HTTP status of err, or 0 if err is not a StatusError.
func Status(err error) int {
	var se *StatusError
	if errors.As(err, &se) {
		return se.Status
	}
	return 0
}

var (
	// ErrNoHTTPClone is a repository the forge names no HTTP clone URL for.
	ErrNoHTTPClone = errors.New("no HTTP clone URL")
	// ErrThreadResolved is a reply refused because its thread is resolved.
	ErrThreadResolved = errors.New("comment thread is resolved")
	// ErrUnsupported is a call the forge has no counterpart for.
	ErrUnsupported = errors.New("not supported by this forge")
)

// Client is a forge on the team's bot token.
type Client interface {
	// ListProjectRepos is every repository in the project, archived ones
	// included and flagged; ErrUnsupported on a forge without project-wide
	// listing.
	ListProjectRepos(ctx context.Context, project string) ([]Repo, error)
	// GetProject proves the project exists and the token can read it.
	GetProject(ctx context.Context, project string) error
	RepoInfo(ctx context.Context, project, repo string) (Repo, error)
	// DefaultBranch is a ref id (refs/heads/main).
	DefaultBranch(ctx context.Context, project, repo string) (string, error)
	// BranchHead is the commit branch points at; no such branch is
	// found=false with a nil error.
	BranchHead(ctx context.Context, project, repo, branch string) (commit string, found bool, err error)
	// ChangedPaths are the paths changed between commits a and b, either way
	// round, a moved file's source path included.
	ChangedPaths(ctx context.Context, project, repo, a, b string) ([]string, error)
	CreateBranch(ctx context.Context, project, repo, name, startPoint string) error
	DeleteBranch(ctx context.Context, project, repo, name string) error
	// EditFile commits content as the whole new body of path on branch and
	// returns the new commit's id. sourceCommitID is the commit content was
	// derived from; "" adds a new file.
	EditFile(ctx context.Context, project, repo, branch, path, sourceCommitID, message string, content []byte) (string, error)
	// DefaultReviewers are the user names the repo asks to review a PR from
	// fromBranch to toBranch.
	DefaultReviewers(ctx context.Context, project, repo string, repoID int, fromBranch, toBranch string) ([]string, error)
	CreatePR(ctx context.Context, project, repo string, pr NewPR) (int, error)
	// PRState is PROpen, PRMerged or PRDeclined.
	PRState(ctx context.Context, project, repo string, prID int) (string, error)
	// PRByBranch is the newest PR, in any state, whose source is branch in
	// this repo; none is found=false with a nil error.
	PRByBranch(ctx context.Context, project, repo, branch string) (prID int, state string, found bool, err error)
	PostPRComment(ctx context.Context, project, repo string, prID int, text string) (id, version int, err error)
	// ReplyToComment answers one comment in its thread and returns the new
	// comment's id; ErrThreadResolved when the thread takes no reply.
	ReplyToComment(ctx context.Context, project, repo string, prID, parentCommentID int, text string) (int, error)
	// BrowseURL is a file's page at commit at, scrolled to line when line > 0.
	BrowseURL(project, repo, path, at string, line int) string
	// BotUsername is the account the token belongs to.
	BotUsername() string
	// GitAuthHeader is the value of git's Authorization header, e.g.
	// "Bearer <token>". A secret: never logged.
	GitAuthHeader() string
	// AcceptAccess accepts a pending invitation to the repo; a no-op on a
	// forge that has none.
	AcceptAccess(ctx context.Context, project, repo string) error
	// WithToken is the forge on the caller's own token.
	WithToken(token string) Admin
	WebhookDecoder
}

// WebhookDecoder reads a forge's webhook deliveries.
type WebhookDecoder interface {
	// WebhookPing reports a connection test, answered 200 before the body is
	// read.
	WebhookPing(h http.Header) bool
	// WebhookSignature is the hex HMAC-SHA-256 of the raw body as delivered;
	// header is the name of the header it comes in, for the 401's text.
	WebhookSignature(h http.Header) (digest, header string, ok bool)
	DecodeWebhook(h http.Header, body []byte) (Event, error)
}

// EventKind is what a delivery means to maloney.
type EventKind int

// The kinds of a delivery; the zero value is one nothing is done for.
const (
	EventIgnored EventKind = iota
	EventComment
	EventPRClosed
)

// Event is one webhook delivery.
type Event struct {
	Kind EventKind
	// Name is the forge's own event name, for logs.
	Name          string
	Project, Repo string
	PRID          int
	CommentID     int64
	// ParentID is the comment replied to (on a flat-thread forge the thread's
	// first comment), 0 for a top-level comment.
	ParentID int64
	Text     string
	// Author is the commenter's login, AuthorSlug its URL-safe form; the two
	// may be equal, the slug may be empty.
	Author, AuthorSlug string
	// State is PRMerged, PRDeclined or PRDeleted for EventPRClosed.
	State string
}

// Hook is a webhook as the forge stores it.
type Hook struct {
	ID int
	// Name is "" on a forge whose hooks have no name.
	Name, URL string
	Raw       map[string]any
}

// HookSpec is the webhook a team should have.
type HookSpec struct{ Name, URL, Secret string }

// Access is a user's effective permission on a target. Label is the forge's
// word for it, "" for none.
type Access struct {
	CanWrite bool
	Label    string
}

// Admin is a forge on the caller's own (admin) token, for onboarding. repo ""
// addresses the whole project.
type Admin interface {
	Hooks(ctx context.Context, project, repo string) ([]Hook, error)
	// HookDrift is what h must change to match spec, in the forge's own
	// words; empty when it is up to date.
	HookDrift(h Hook, spec HookSpec) []string
	CreateHook(ctx context.Context, project, repo string, spec HookSpec) (id int, err error)
	UpdateHook(ctx context.Context, project, repo string, id int, spec HookSpec) error
	DeleteHook(ctx context.Context, project, repo string, id int) error
	Access(ctx context.Context, project, repo, username string) (Access, error)
	// GrantWrite lets username write to the target; label is the forge's word
	// for the permission granted.
	GrantWrite(ctx context.Context, project, repo, username string) (label string, err error)
	ListProjectRepos(ctx context.Context, project string) ([]Repo, error)
}

// PRURL is a pull request's page on f, each path segment escaped, without a
// client or a token; "" when f.BaseURL is no absolute URL. Userinfo, query
// and fragment of the base URL are dropped.
func PRURL(f config.Forge, project, repo string, id int) string {
	u, err := url.Parse(strings.TrimSuffix(f.BaseURL, "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment = nil, "", false, ""
	project, repo = url.PathEscape(project), url.PathEscape(repo)
	page := fmt.Sprintf("/projects/%s/repos/%s/pull-requests/%d/overview", project, repo, id)
	if f.Kind == config.KindGitHub {
		page = fmt.Sprintf("/%s/%s/pull/%d", project, repo, id)
	}
	u.RawPath = u.EscapedPath() + page
	// The escapes come from url.PathEscape, so unescaping cannot fail.
	u.Path, _ = url.PathUnescape(u.RawPath)
	return u.String()
}
