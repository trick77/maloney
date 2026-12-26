package bitbucket

import (
	"errors"
	"net/http"
	"testing"

	"github.com/trick77/maloney/internal/forge"
)

func TestWebhookPing(t *testing.T) {
	c := &Client{}
	for key, want := range map[string]bool{"diagnostics:ping": true, "pr:merged": false, "": false} {
		h := http.Header{}
		h.Set("X-Event-Key", key)
		if got := c.WebhookPing(h); got != want {
			t.Errorf("WebhookPing(%q) = %v, want %v", key, got, want)
		}
	}
}

func TestWebhookSignature(t *testing.T) {
	c := &Client{}
	for _, tc := range []struct {
		value, digest string
		ok            bool
	}{
		{"sha256=ab12", "ab12", true},
		{"sha256=AB12", "AB12", true},
		{"ab12", "", false},
		{"sha1=ab12", "", false},
		{"", "", false},
	} {
		h := http.Header{}
		if tc.value != "" {
			h.Set("X-Hub-Signature", tc.value)
		}
		digest, header, ok := c.WebhookSignature(h)
		if digest != tc.digest || header != "X-Hub-Signature" || ok != tc.ok {
			t.Errorf("WebhookSignature(%q) = %q, %q, %v", tc.value, digest, header, ok)
		}
	}
}

func TestDecodeWebhook(t *testing.T) {
	const (
		plat = `{"repository":{"slug":"svc","project":{"key":"PLAT"}}}`
		fork = `{"repository":{"slug":"fork","project":{"key":"~BOB"}}}`
	)
	closed := func(name, state string) forge.Event {
		return forge.Event{Kind: forge.EventPRClosed, Name: name, Project: "PLAT", Repo: "svc", PRID: 42, State: state}
	}
	for _, tc := range []struct {
		name, body string
		want       forge.Event
	}{
		{"merged", `{"eventKey":"pr:merged","pullRequest":{"id":42,"toRef":` + plat + `,"fromRef":` + fork + `}}`,
			closed("pr:merged", forge.PRMerged)},
		{"declined, repository on fromRef only", `{"eventKey":"pr:declined","pullRequest":{"id":42,"toRef":{},"fromRef":` + plat + `}}`,
			closed("pr:declined", forge.PRDeclined)},
		{"deleted, no fromRef", `{"eventKey":"pr:deleted","pullRequest":{"id":42,"toRef":` + plat + `}}`,
			closed("pr:deleted", forge.PRDeleted)},
		{"no repository on either side", `{"eventKey":"pr:merged","pullRequest":{"id":42}}`,
			forge.Event{Kind: forge.EventPRClosed, Name: "pr:merged", PRID: 42, State: forge.PRMerged}},
		{"reply", `{"eventKey":"pr:comment:added","commentParentId":501,"pullRequest":{"id":42,"toRef":` + plat + `},
			"comment":{"id":7,"text":"Fehlalarm","author":{"name":"Bob","slug":"bob"}}}`,
			forge.Event{Kind: forge.EventComment, Name: "pr:comment:added", Project: "PLAT", Repo: "svc", PRID: 42,
				CommentID: 7, ParentID: 501, ReplyTo: 7, Text: "Fehlalarm", Author: "Bob", AuthorSlug: "bob"}},
		{"top-level comment, author without a slug", `{"eventKey":"pr:comment:added","pullRequest":{"id":42,"toRef":` + plat + `},
			"comment":{"id":7,"text":"hi","author":{"name":"Bob"}}}`,
			forge.Event{Kind: forge.EventComment, Name: "pr:comment:added", Project: "PLAT", Repo: "svc", PRID: 42,
				CommentID: 7, ReplyTo: 7, Text: "hi", Author: "Bob"}},
		{"unhandled event", `{"eventKey":"repo:refs_changed","changes":[]}`,
			forge.Event{Kind: forge.EventIgnored, Name: "repo:refs_changed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := (&Client{}).DecodeWebhook(http.Header{}, []byte(tc.body))
			if err != nil || got != tc.want {
				t.Errorf("event = %+v, %v\nwant %+v", got, err, tc.want)
			}
		})
	}
}

func TestDecodeWebhookInvalid(t *testing.T) {
	for name, body := range map[string]string{
		"no JSON":           `{nope`,
		"no eventKey":       `{}`,
		"no PR id":          `{"eventKey":"pr:merged","pullRequest":{}}`,
		"no comment":        `{"eventKey":"pr:comment:added","pullRequest":{"id":42}}`,
		"no comment id":     `{"eventKey":"pr:comment:added","pullRequest":{"id":42},"comment":{"author":{"name":"bob"}}}`,
		"no comment author": `{"eventKey":"pr:comment:added","pullRequest":{"id":42},"comment":{"id":7}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if ev, err := (&Client{}).DecodeWebhook(http.Header{}, []byte(body)); !errors.Is(err, errInvalidPayload) {
				t.Errorf("event = %+v, err = %v, want errInvalidPayload", ev, err)
			}
		})
	}
}
