package forge

import (
	"errors"
	"fmt"
	"testing"

	"github.com/trick77/maloney/internal/config"
)

func TestStatus(t *testing.T) {
	se := &StatusError{Method: "GET", Path: "/x", Status: 404, Body: "gone"}
	if got := se.Error(); got != "GET /x: HTTP 404: gone" {
		t.Errorf("message = %q", got)
	}
	bare := &StatusError{Method: "GET", Path: "/x", Status: 500}
	if got := bare.Error(); got != "GET /x: HTTP 500" {
		t.Errorf("bare message = %q", got)
	}
	if got := Status(fmt.Errorf("read: %w", se)); got != 404 {
		t.Errorf("Status(wrapped) = %d, want 404", got)
	}
	if Status(errors.New("other")) != 0 || Status(nil) != 0 {
		t.Error("Status of a non-StatusError must be 0")
	}
}

func TestPRURL(t *testing.T) {
	for _, tc := range []struct{ kind, base, project, repo, want string }{
		{config.KindBitbucket, "https://bb.example/ctx/", "P", "a b",
			"https://bb.example/ctx/projects/P/repos/a%20b/pull-requests/7/overview"},
		{"", "https://bb.example", "P", "r", "https://bb.example/projects/P/repos/r/pull-requests/7/overview"},
		{config.KindBitbucket, "https://u:p@bb.example?x=1#f", "P", "a b",
			"https://bb.example/projects/P/repos/a%20b/pull-requests/7/overview"},
		// A key or slug never adds a path segment.
		{config.KindBitbucket, "https://bb.example/ctx", "X/", "a b",
			"https://bb.example/ctx/projects/X%2F/repos/a%20b/pull-requests/7/overview"},
		{config.KindBitbucket, "not a url", "P", "r", ""},
		{config.KindBitbucket, "://", "P", "r", ""},
		{config.KindGitHub, "https://github.com", "octo-org", "my.repo", "https://github.com/octo-org/my.repo/pull/7"},
		{config.KindGitHub, "https://u:p@ghe.example/ctx?x=1#f", "o/x", "a b", "https://ghe.example/ctx/o%2Fx/a%20b/pull/7"},
		{config.KindGitHub, "not a url", "o", "r", ""},
	} {
		if got := PRURL(config.Forge{Kind: tc.kind, BaseURL: tc.base}, tc.project, tc.repo, 7); got != tc.want {
			t.Errorf("PRURL(%q, %q) = %q, want %q", tc.kind, tc.base, got, tc.want)
		}
	}
}
