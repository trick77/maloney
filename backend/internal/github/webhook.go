package github

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/trick77/maloney/internal/forge"
)

const (
	eventHeader     = "X-GitHub-Event"
	signatureHeader = "X-Hub-Signature-256"
)

// The events acted on.
const (
	eventPullRequest   = "pull_request"
	eventReviewComment = "pull_request_review_comment"
)

// trustedAuthors are the author associations whose comments count. On a
// public repo anyone can comment, and a comment can mute a finding.
var trustedAuthors = []string{"OWNER", "MEMBER", "COLLABORATOR"}

var errInvalidPayload = errors.New("invalid webhook payload")

// WebhookPing reports the delivery GitHub sends when a hook is created.
func (c *Client) WebhookPing(h http.Header) bool { return h.Get(eventHeader) == "ping" }

// WebhookSignature is the hex digest of X-Hub-Signature-256.
func (c *Client) WebhookSignature(h http.Header) (digest, header string, ok bool) {
	digest, ok = strings.CutPrefix(h.Get(signatureHeader), "sha256=")
	if !ok {
		return "", signatureHeader, false
	}
	return digest, signatureHeader, true
}

type payload struct {
	Action      string `json:"action"`
	PullRequest struct {
		Number int  `json:"number"`
		Merged bool `json:"merged"`
	} `json:"pull_request"`
	Comment struct {
		ID          int64  `json:"id"`
		InReplyToID int64  `json:"in_reply_to_id"`
		Body        string `json:"body"`
		// AuthorAssociation is the author's tie to the repository.
		AuthorAssociation string `json:"author_association"`
		User              struct {
			Login string `json:"login"`
		} `json:"user"`
	} `json:"comment"`
	Repository struct {
		Name  string `json:"name"`
		Owner struct {
			Login string `json:"login"`
		} `json:"owner"`
	} `json:"repository"`
}

// DecodeWebhook reads a delivery: a closed PR, a new review comment by
// someone with a tie to the repo, or an event nothing is done for. One acted
// on that lacks the PR's number, or the comment's id or author, is an error.
func (c *Client) DecodeWebhook(h http.Header, body []byte) (forge.Event, error) {
	name := h.Get(eventHeader)
	ignored := forge.Event{Name: name}
	if name != eventPullRequest && name != eventReviewComment {
		// Not decoded: another event's fields may have other types.
		if !json.Valid(body) {
			return forge.Event{}, fmt.Errorf("%w: not JSON", errInvalidPayload)
		}
		return ignored, nil
	}
	var p payload
	if err := json.Unmarshal(body, &p); err != nil {
		return forge.Event{}, fmt.Errorf("%w: %w", errInvalidPayload, err)
	}
	ev := forge.Event{
		Name:    name,
		Project: p.Repository.Owner.Login,
		Repo:    p.Repository.Name,
		PRID:    p.PullRequest.Number,
	}
	switch {
	case name == eventPullRequest && p.Action == "closed":
		ev.Kind = forge.EventPRClosed
		ev.State = closedState(p.PullRequest.Merged)
	case name == eventReviewComment && p.Action == "created":
		ev.Kind = forge.EventComment
		ev.CommentID, ev.ParentID, ev.Text = p.Comment.ID, p.Comment.InReplyToID, p.Comment.Body
		// GitHub takes a reply under a thread's first comment only.
		if ev.ReplyTo = ev.ParentID; ev.ReplyTo == 0 {
			ev.ReplyTo = ev.CommentID
		}
		ev.Author, ev.AuthorSlug = p.Comment.User.Login, p.Comment.User.Login
		if ev.CommentID <= 0 || ev.Author == "" {
			return forge.Event{}, fmt.Errorf("%w: comment.id and comment.user.login are required", errInvalidPayload)
		}
		if !slices.Contains(trustedAuthors, p.Comment.AuthorAssociation) {
			ignored.Name += " (author without access)"
			return ignored, nil
		}
	default:
		return ignored, nil
	}
	if ev.PRID <= 0 {
		return forge.Event{}, fmt.Errorf("%w: pull_request.number is required", errInvalidPayload)
	}
	return ev, nil
}
