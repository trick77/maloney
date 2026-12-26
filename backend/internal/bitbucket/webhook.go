package bitbucket

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/trick77/maloney/internal/forge"
)

var _ forge.WebhookDecoder = (*Client)(nil)

const signatureHeader = "X-Hub-Signature"

// The event keys acted on.
const (
	eventCommentAdded = "pr:comment:added"
	eventMerged       = "pr:merged"
	eventDeclined     = "pr:declined"
	eventDeleted      = "pr:deleted"
)

// closedStates maps the closing events to the state they leave the PR in.
var closedStates = map[string]string{
	eventMerged:   forge.PRMerged,
	eventDeclined: forge.PRDeclined,
	eventDeleted:  forge.PRDeleted,
}

// delivery is one webhook body, only the fields read here. Unknown fields
// are allowed: Bitbucket adds fields across versions.
type delivery struct {
	EventKey    string `json:"eventKey"`
	PullRequest struct {
		ID      int         `json:"id"`
		FromRef deliveryRef `json:"fromRef"`
		ToRef   deliveryRef `json:"toRef"`
	} `json:"pullRequest"`
	Comment *deliveryComment `json:"comment"`
	// CommentParentID is the comment a reply hangs under, 0 on a top-level
	// comment. Bitbucket sends it beside the comment, not inside it.
	CommentParentID int64 `json:"commentParentId"`
}

// deliveryRef is a branch end of the PR. Bitbucket omits the repository on
// one side in some payload shapes, so it is optional.
type deliveryRef struct {
	Repository *struct {
		Slug    string `json:"slug"`
		Project struct {
			Key string `json:"key"`
		} `json:"project"`
	} `json:"repository"`
}

type deliveryComment struct {
	ID     int64  `json:"id"`
	Text   string `json:"text"`
	Author struct {
		// Name is the login, Slug its URL-safe form.
		Name string `json:"name"`
		Slug string `json:"slug"`
	} `json:"author"`
}

var errInvalidPayload = errors.New("invalid webhook payload")

// WebhookPing reports Bitbucket's "Test connection", which it sends unsigned.
func (c *Client) WebhookPing(h http.Header) bool {
	return h.Get("X-Event-Key") == "diagnostics:ping"
}

// WebhookSignature is the digest in X-Hub-Signature, sent as "sha256=<hex>".
func (c *Client) WebhookSignature(h http.Header) (digest, header string, ok bool) {
	digest, ok = strings.CutPrefix(h.Get(signatureHeader), "sha256=")
	if !ok {
		return "", signatureHeader, false
	}
	return digest, signatureHeader, true
}

// DecodeWebhook parses a delivery and checks what every handled event needs:
// the event key and, for the events acted on, the PR id; a comment event also
// needs the comment's id and author. The event is named by the body, which
// the signature covers, not by the X-Event-Key header, which it does not.
func (c *Client) DecodeWebhook(_ http.Header, body []byte) (forge.Event, error) {
	var d delivery
	if err := json.Unmarshal(body, &d); err != nil {
		return forge.Event{}, fmt.Errorf("%w: %w", errInvalidPayload, err)
	}
	if d.EventKey == "" {
		return forge.Event{}, fmt.Errorf("%w: eventKey is required", errInvalidPayload)
	}
	ev := forge.Event{Name: d.EventKey}
	state, closed := closedStates[d.EventKey]
	switch {
	case closed:
		ev.Kind, ev.State = forge.EventPRClosed, state
	case d.EventKey == eventCommentAdded:
		ev.Kind = forge.EventComment
	default:
		return ev, nil
	}
	if d.PullRequest.ID <= 0 {
		return forge.Event{}, fmt.Errorf("%w: pullRequest.id is required", errInvalidPayload)
	}
	ev.PRID = d.PullRequest.ID
	ev.Project, ev.Repo = d.projectRepo()
	if ev.Kind == forge.EventComment {
		switch cm := d.Comment; {
		case cm == nil || cm.ID <= 0:
			return forge.Event{}, fmt.Errorf("%w: comment.id is required", errInvalidPayload)
		case cm.Author.Name == "" && cm.Author.Slug == "":
			return forge.Event{}, fmt.Errorf("%w: comment.author is required", errInvalidPayload)
		default:
			ev.CommentID, ev.ParentID, ev.ReplyTo, ev.Text = cm.ID, d.CommentParentID, cm.ID, cm.Text
			ev.Author, ev.AuthorSlug = cm.Author.Name, cm.Author.Slug
		}
	}
	return ev, nil
}

// projectRepo is the repository the PR targets, toRef first and fromRef
// second: either side may carry it. The key is Bitbucket's own spelling,
// the one the runner stores from the API, so the store's exact match holds.
func (d *delivery) projectRepo() (project, repo string) {
	for _, r := range []deliveryRef{d.PullRequest.ToRef, d.PullRequest.FromRef} {
		if r.Repository != nil {
			return r.Repository.Project.Key, r.Repository.Slug
		}
	}
	return "", ""
}
