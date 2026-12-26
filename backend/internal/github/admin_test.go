package github

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/trick77/maloney/internal/fakes"
	"github.com/trick77/maloney/internal/forge"
)

func TestHookLifecycle(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	sink := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(sink.Close)
	admin := e.bot.WithToken(fakes.AdminToken)
	spec := forge.HookSpec{Name: "maloney", URL: sink.URL + "/webhooks/shop", Secret: "s3cret"}

	id, err := admin.CreateHook(ctx, owner, repo, spec)
	if err != nil {
		t.Fatal(err)
	}
	only := func() forge.Hook {
		t.Helper()
		hooks, err := admin.Hooks(ctx, owner, repo)
		if err != nil || len(hooks) != 1 {
			t.Fatalf("hooks = %+v, %v", hooks, err)
		}
		return hooks[0]
	}
	h := only()
	if h.ID != id || h.Name != "" || h.URL != spec.URL {
		t.Errorf("hook = %+v", h)
	}
	if drift := admin.HookDrift(h, spec); drift == nil || len(drift) != 0 {
		t.Errorf("drift of a fresh hook = %#v, want none", drift)
	}

	moved := spec
	moved.URL = sink.URL + "/webhooks/other"
	want := []string{"url: '" + spec.URL + "' -> '" + moved.URL + "'"}
	if drift := admin.HookDrift(h, moved); !slices.Equal(drift, want) {
		t.Errorf("drift = %q, want %q", drift, want)
	}
	if err := admin.UpdateHook(ctx, owner, repo, id, moved); err != nil {
		t.Fatal(err)
	}
	if drift := admin.HookDrift(only(), moved); len(drift) != 0 {
		t.Errorf("drift after the update = %q", drift)
	}

	// GitHub's 404 is "no admin rights" on a repo the token reads, and stays
	// a 404 on one that does not exist.
	alice := e.bot.WithToken(fakes.AliceToken)
	if hooks, err := alice.Hooks(ctx, owner, repo); hooks != nil || forge.Status(err) != http.StatusForbidden {
		t.Errorf("hooks without admin rights = %v, %v, want a 403", hooks, err)
	}
	if _, err := alice.Hooks(ctx, owner, "gone"); forge.Status(err) != http.StatusNotFound {
		t.Errorf("hooks of no repo = %v, want a 404", err)
	}
	if err := admin.DeleteHook(ctx, owner, repo, id); err != nil {
		t.Fatal(err)
	}
	if hooks, err := admin.Hooks(ctx, owner, repo); err != nil || len(hooks) != 0 {
		t.Errorf("hooks after the delete = %v, %v", hooks, err)
	}
	if err := admin.DeleteHook(ctx, owner, repo, id); forge.Status(err) != http.StatusNotFound {
		t.Errorf("second delete = %v, want a 404", err)
	}
}

func TestHookDrift(t *testing.T) {
	c := newClient(t, "https://github.com", "x")
	spec := forge.HookSpec{URL: "https://m/webhooks/t", Secret: "s"}
	good := func() map[string]any {
		return map[string]any{
			"active": true,
			"events": []any{"pull_request_review_comment", "pull_request"},
			"config": map[string]any{"content_type": "json", "insecure_ssl": "0", "secret": "********"},
		}
	}
	for name, tc := range map[string]struct {
		url  string
		edit func(raw, conf map[string]any)
		want []string
	}{
		"up to date":           {spec.URL, func(_, _ map[string]any) {}, []string{}},
		"number as ssl":        {spec.URL, func(_, conf map[string]any) { conf["insecure_ssl"] = 0.0 }, []string{}},
		"ssl off, as a number": {spec.URL, func(_, conf map[string]any) { conf["insecure_ssl"] = 1.0 }, []string{"insecure_ssl: 1 -> 0"}},
		"defaults": {spec.URL, func(raw, _ map[string]any) { raw["config"] = map[string]any{} },
			[]string{"content_type: form -> json", "secret: (unset) -> (set)"}},
		"empty secret": {spec.URL, func(_, conf map[string]any) { conf["secret"] = "" }, []string{"secret: (unset) -> (set)"}},
		"all, in order": {"", func(raw, conf map[string]any) {
			raw["active"] = false
			raw["events"] = []any{"push", "pull_request", "issues"}
			conf["content_type"], conf["insecure_ssl"] = "form", "1"
			delete(conf, "secret")
		}, []string{
			"url: None -> 'https://m/webhooks/t'",
			"events: missing=['pull_request_review_comment'] extra=['issues', 'push']",
			"active: False -> True",
			"content_type: form -> json",
			"insecure_ssl: 1 -> 0",
			"secret: (unset) -> (set)",
		}},
	} {
		raw := good()
		tc.edit(raw, raw["config"].(map[string]any))
		if got := c.HookDrift(forge.Hook{URL: tc.url, Raw: raw}, spec); got == nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s: drift = %q, want %q", name, got, tc.want)
		}
	}
}

func TestHookBody(t *testing.T) {
	s, c := newStub(t, reply(201, `{"id":9}`))
	spec := forge.HookSpec{Name: "maloney", URL: "https://m/webhooks/t", Secret: "s"}
	if id, err := c.CreateHook(t.Context(), "P", "r", spec); err != nil || id != 9 {
		t.Fatalf("id = %d, %v", id, err)
	}
	if err := c.UpdateHook(t.Context(), "P", "r", 9, spec); err != nil {
		t.Fatal(err)
	}
	seen := s.requests()
	if seen[1].Method != http.MethodPatch || seen[1].Raw != "/api/v3/repos/P/r/hooks/9" {
		t.Errorf("update = %s %s", seen[1].Method, seen[1].Raw)
	}
	for _, r := range seen {
		conf := hookConfig(r.Body)
		if r.Body["name"] != "web" || r.Body["active"] != true || conf["url"] != spec.URL || conf["secret"] != "s" ||
			conf["content_type"] != "json" || conf["insecure_ssl"] != "0" ||
			!slices.Equal(r.Body["events"].([]any), []any{"pull_request", "pull_request_review_comment"}) {
			t.Errorf("body = %v", r.Body)
		}
	}
	_, c = newStub(t, reply(201, `{}`))
	if _, err := c.CreateHook(t.Context(), "P", "r", spec); err == nil {
		t.Error("a created hook without an id must fail")
	}
}

func TestWholeProjectIsUnsupported(t *testing.T) {
	s, c := newStub(t, reply(200, `{}`))
	ctx := t.Context()
	_, hooks := c.Hooks(ctx, "P", "")
	_, create := c.CreateHook(ctx, "P", "", forge.HookSpec{})
	_, access := c.Access(ctx, "P", "", "u")
	_, grant := c.GrantWrite(ctx, "P", "", "u")
	for name, err := range map[string]error{
		"hooks": hooks, "create": create, "access": access, "grant": grant,
		"update": c.UpdateHook(ctx, "P", "", 1, forge.HookSpec{}),
		"delete": c.DeleteHook(ctx, "P", "", 1),
	} {
		if !errors.Is(err, forge.ErrUnsupported) {
			t.Errorf("%s = %v, want ErrUnsupported", name, err)
		}
	}
	if n := len(s.requests()); n != 0 {
		t.Errorf("%d requests went out, want none", n)
	}
}

func TestGrantAndAccept(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	admin := e.bot.WithToken(fakes.AdminToken)
	access := func(want forge.Access) {
		t.Helper()
		if got, err := admin.Access(ctx, owner, repo, fakes.BotUser); err != nil || got != want {
			t.Errorf("access = %+v, %v; want %+v", got, err, want)
		}
	}
	access(forge.Access{})
	if err := e.bot.AcceptAccess(ctx, owner, repo); err != nil {
		t.Errorf("nothing to accept = %v", err)
	}
	// An invitation to another repo is left alone.
	for _, r := range []string{fakes.SeedClean, repo} {
		if label, err := admin.GrantWrite(ctx, owner, r, fakes.BotUser); err != nil || label != "write" {
			t.Fatalf("grant = %q, %v", label, err)
		}
	}
	access(forge.Access{}) // invited, not in
	if err := e.bot.AcceptAccess(ctx, "shop", "SHOP-api"); err != nil {
		t.Fatal(err)
	}
	access(forge.Access{CanWrite: true, Label: "write"})
	if got, err := admin.Access(ctx, owner, fakes.SeedClean, fakes.BotUser); err != nil || got.CanWrite {
		t.Errorf("access to the other repo = %+v, %v", got, err)
	}
	if label, err := admin.GrantWrite(ctx, owner, repo, fakes.BotUser); err != nil || label != "write" {
		t.Errorf("second grant = %q, %v", label, err)
	}
	if _, err := e.bot.WithToken(fakes.AliceToken).GrantWrite(ctx, owner, repo, fakes.BotUser); forge.Status(err) != http.StatusForbidden {
		t.Errorf("grant without admin rights = %v, want a 403", err)
	}
}

func TestAcceptAccessWalksEveryPage(t *testing.T) {
	s, c := newStub(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPatch:
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Query().Get("page") == "2":
			reply(200, `[{"id":2,"repository":{"full_name":"Acme/API"}}]`)(w, r)
		default:
			w.Header().Set("Link", `<https://x/y?page=2>; rel="next"`)
			reply(200, `[{"id":1,"repository":{"full_name":"acme/api2"}}]`)(w, r)
		}
	})
	if err := c.AcceptAccess(t.Context(), "acme", "api"); err != nil {
		t.Fatal(err)
	}
	seen := s.requests()
	if last := seen[len(seen)-1]; len(seen) != 3 || last.Method != http.MethodPatch ||
		last.Raw != "/api/v3/user/repository_invitations/2" {
		t.Errorf("requests = %+v", seen)
	}
}

func TestAccessLabels(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   forge.Access
		fails  bool
	}{
		{200, `{"permission":"admin"}`, forge.Access{CanWrite: true, Label: "admin"}, false},
		{200, `{"permission":"maintain"}`, forge.Access{CanWrite: true, Label: "maintain"}, false},
		{200, `{"permission":"write"}`, forge.Access{CanWrite: true, Label: "write"}, false},
		{200, `{"permission":"read"}`, forge.Access{Label: "read"}, false},
		{200, `{"permission":"none"}`, forge.Access{}, false},
		{404, `{"message":"ghost is not a user"}`, forge.Access{}, false},
		{403, `{}`, forge.Access{}, true},
	} {
		_, c := newStub(t, reply(tc.status, tc.body))
		got, err := c.Access(t.Context(), "P", "r", "u")
		if got != tc.want || (err != nil) != tc.fails {
			t.Errorf("%d %s: %+v, %v", tc.status, tc.body, got, err)
		}
	}
}
