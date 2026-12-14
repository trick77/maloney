package webhook

import (
	"encoding/json"
	"errors"
	"fmt"
)

// The events the handler acts on: exactly onboarding.WebhookEvents.
const (
	EventCommentAdded = "pr:comment:added"
	EventMerged       = "pr:merged"
	EventDeclined     = "pr:declined"
	EventDeleted      = "pr:deleted"
)

// payload is one Bitbucket Data Center delivery, only the fields read here.
// Unknown fields are allowed: Bitbucket adds fields across versions.
type payload struct {
	EventKey    string      `json:"eventKey"`
	PullRequest pullRequest `json:"pullRequest"`
	Comment     *prComment  `json:"comment"`
	// CommentParentID is the comment a reply hangs under, 0 on a top-level
	// comment. Bitbucket sends it beside the comment, not inside it.
	CommentParentID int64 `json:"commentParentId"`
}

type pullRequest struct {
	ID      int `json:"id"`
	FromRef ref `json:"fromRef"`
	ToRef   ref `json:"toRef"`
}

// ref is a branch end of the PR. Bitbucket omits the repository on one side
// in some payload shapes, so it is optional.
type ref struct {
	Repository *repository `json:"repository"`
}

type repository struct {
	Slug    string `json:"slug"`
	Project struct {
		Key string `json:"key"`
	} `json:"project"`
}

type prComment struct {
	ID     int64  `json:"id"`
	Text   string `json:"text"`
	Author user   `json:"author"`
}

// user is a Bitbucket account: Name is the login, Slug its URL-safe form.
type user struct {
	Name string `json:"name"`
	Slug string `json:"slug"`
}

var errInvalidPayload = errors.New("invalid webhook payload")

// decode parses a delivery and checks what every handled event needs: the
// event key and, for the events acted on, the PR id; a comment event also
// needs the comment's id and author.
func decode(body []byte) (*payload, error) {
	var p payload
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, fmt.Errorf("%w: %w", errInvalidPayload, err)
	}
	switch {
	case p.EventKey == "":
		return nil, fmt.Errorf("%w: eventKey is required", errInvalidPayload)
	case !handled[p.EventKey]:
		return &p, nil
	case p.PullRequest.ID <= 0:
		return nil, fmt.Errorf("%w: pullRequest.id is required", errInvalidPayload)
	}
	if p.EventKey == EventCommentAdded {
		switch c := p.Comment; {
		case c == nil || c.ID <= 0:
			return nil, fmt.Errorf("%w: comment.id is required", errInvalidPayload)
		case c.Author.Name == "" && c.Author.Slug == "":
			return nil, fmt.Errorf("%w: comment.author is required", errInvalidPayload)
		}
	}
	return &p, nil
}

// handled are the event keys acted on.
var handled = map[string]bool{EventCommentAdded: true, EventMerged: true, EventDeclined: true, EventDeleted: true}

// projectRepo is the repository the PR targets, toRef first and fromRef
// second: either side may carry it. The key is Bitbucket's own spelling,
// the one the runner stores from the API, so the store's exact match holds.
func (p *payload) projectRepo() (project, repo string) {
	for _, r := range []ref{p.PullRequest.ToRef, p.PullRequest.FromRef} {
		if r.Repository != nil {
			return r.Repository.Project.Key, r.Repository.Slug
		}
	}
	return "", ""
}
