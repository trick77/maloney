package github

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/trick77/ship/kit/waittest"

	"github.com/trick77/maloney/internal/fakes"
	"github.com/trick77/maloney/internal/forge"
)

// What the fake delivers decodes: the ping, a comment, a reply, a decline
// and a merge, each signed with the hook's secret.
func TestDeliveries(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	type delivery struct {
		header http.Header
		body   []byte
	}
	got := make(chan delivery, 16)
	sink := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- delivery{r.Header.Clone(), body}
	}))
	t.Cleanup(sink.Close)
	next := func() delivery {
		t.Helper()
		d := waittest.Recv(t, "a delivery", got)
		mac := hmac.New(sha256.New, []byte("s3cret"))
		mac.Write(d.body)
		if sig, _, ok := e.bot.WebhookSignature(d.header); !ok || sig != hex.EncodeToString(mac.Sum(nil)) {
			t.Errorf("signature = %q, %v", sig, ok)
		}
		return d
	}
	want := func(ev forge.Event) {
		t.Helper()
		d := next()
		if e.bot.WebhookPing(d.header) {
			t.Error("an event reads as a ping")
		}
		ev.Project, ev.Repo = owner, repo
		if decoded, err := e.bot.DecodeWebhook(d.header, d.body); err != nil || decoded != ev {
			t.Errorf("event = %+v, %v; want %+v", decoded, err, ev)
		}
	}

	if _, err := e.bot.WithToken(fakes.AdminToken).CreateHook(ctx, owner, repo,
		forge.HookSpec{URL: sink.URL, Secret: "s3cret"}); err != nil {
		t.Fatal(err)
	}
	if d := next(); !e.bot.WebhookPing(d.header) {
		t.Errorf("first delivery = %v, want a ping", d.header)
	}

	pr := e.openPR(t, "one")
	root, _, err := e.bot.PostPRComment(ctx, owner, repo, pr, "finding")
	if err != nil {
		t.Fatal(err)
	}
	want(forge.Event{Kind: forge.EventComment, Name: "pull_request_review_comment", PRID: pr, CommentID: int64(root),
		ReplyTo: int64(root), Text: "finding", Author: fakes.BotUser, AuthorSlug: fakes.BotUser})
	answer, err := e.client(t, fakes.AliceToken).ReplyToComment(ctx, owner, repo, pr, root, "mute")
	if err != nil {
		t.Fatal(err)
	}
	want(forge.Event{Kind: forge.EventComment, Name: "pull_request_review_comment", PRID: pr, CommentID: int64(answer),
		ParentID: int64(root), ReplyTo: int64(root), Text: "mute", Author: fakes.AliceUser, AuthorSlug: fakes.AliceUser})

	if err := e.bot.do(ctx, http.MethodPatch, pullPath(owner, repo, pr), nil, map[string]any{"state": "closed"}, nil); err != nil {
		t.Fatal(err)
	}
	want(forge.Event{Kind: forge.EventPRClosed, Name: "pull_request", PRID: pr, State: forge.PRDeclined})
	pr = e.openPR(t, "two")
	if err := e.bot.do(ctx, http.MethodPut, pullPath(owner, repo, pr)+"/merge", nil, map[string]any{}, nil); err != nil {
		t.Fatal(err)
	}
	want(forge.Event{Kind: forge.EventPRClosed, Name: "pull_request", PRID: pr, State: forge.PRMerged})
}

func TestDecodeWebhook(t *testing.T) {
	c := newClient(t, "https://github.com", "x")
	for name, tc := range map[string]struct {
		event, body string
		fails       bool
	}{
		"opened":           {"pull_request", `{"action":"opened","pull_request":{"number":1}}`, false},
		"edited comment":   {"pull_request_review_comment", `{"action":"edited","comment":{"id":1}}`, false},
		"other event":      {"issue_comment", `{"action":"created","comment":"another shape"}`, false},
		"no event":         {"", `{}`, false},
		"not JSON":         {"pull_request", `{`, true},
		"other, not JSON":  {"push", `payload=%7B%7D`, true},
		"no number":        {"pull_request", `{"action":"closed"}`, true},
		"comment, no id":   {"pull_request_review_comment", `{"action":"created","comment":{"user":{"login":"a"}},"pull_request":{"number":1}}`, true},
		"comment, no user": {"pull_request_review_comment", `{"action":"created","comment":{"id":1,"user":null},"pull_request":{"number":1}}`, true},
	} {
		h := http.Header{}
		h.Set("X-GitHub-Event", tc.event)
		ev, err := c.DecodeWebhook(h, []byte(tc.body))
		if (err != nil) != tc.fails {
			t.Errorf("%s: err = %v", name, err)
		}
		if want := (forge.Event{Name: tc.event}); err == nil && ev != want {
			t.Errorf("%s: event = %+v, want %+v", name, ev, want)
		}
	}
}

// Anyone can comment on a public repo; only someone with a tie to it counts.
func TestCommentAuthorAssociation(t *testing.T) {
	c := newClient(t, "https://github.com", "x")
	h := http.Header{}
	h.Set("X-GitHub-Event", "pull_request_review_comment")
	comment := forge.Event{Kind: forge.EventComment, Name: "pull_request_review_comment", Project: "o", Repo: "r",
		PRID: 1, CommentID: 5, ParentID: 4, ReplyTo: 4, Text: "Fehlalarm", Author: "a", AuthorSlug: "a"}
	ignored := forge.Event{Name: "pull_request_review_comment (author without access)"}
	for field, want := range map[string]forge.Event{
		`"author_association":"OWNER",`:        comment,
		`"author_association":"MEMBER",`:       comment,
		`"author_association":"COLLABORATOR",`: comment,
		`"author_association":"CONTRIBUTOR",`:  ignored,
		`"author_association":"NONE",`:         ignored,
		`"author_association":null,`:           ignored,
		``:                                     ignored,
	} {
		body := `{"action":"created","comment":{` + field + `"id":5,"in_reply_to_id":4,"body":"Fehlalarm","user":{"login":"a"}},
			"pull_request":{"number":1},"repository":{"name":"r","owner":{"login":"o"}}}`
		if ev, err := c.DecodeWebhook(h, []byte(body)); err != nil || ev != want {
			t.Errorf("%q: event = %+v, %v, want %+v", field, ev, err, want)
		}
	}
}

func TestWebhookSignature(t *testing.T) {
	c := newClient(t, "https://github.com", "x")
	for value, want := range map[string]string{"": "", "sha1=ab": "", "sha256=ab12": "ab12"} {
		h := http.Header{}
		h.Set("X-Hub-Signature-256", value)
		h.Set("X-Hub-Signature", "sha256=old")
		digest, header, ok := c.WebhookSignature(h)
		if digest != want || header != "X-Hub-Signature-256" || ok != (want != "") {
			t.Errorf("%q: %q, %q, %v", value, digest, header, ok)
		}
	}
}
