package llm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/trick77/toolkit/llmwire"
	"github.com/trick77/toolkit/llmwire/llmwiretest"
)

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

// Obviously fake keys: only ever sent to the test servers.
const (
	teamKey   = "team-key-for-tests"
	sharedKey = "shared-gateway-key-for-tests"
)

func envOf(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func testSchema() Schema {
	return Schema{Name: "answer", Schema: map[string]any{
		"type": "object", "additionalProperties": false, "required": []any{"ok"},
		"properties": map[string]any{"ok": map[string]any{"type": "boolean"}},
	}}
}

// gatewayRegistry is llmwiretest's profiles with a litellm provider, which
// gateway routing needs.
func gatewayRegistry(t *testing.T) *llmwire.Registry {
	t.Helper()
	doc := strings.Replace(string(llmwiretest.Profiles()), "  llmwiretest: {}\n", "  llmwiretest: {}\n  litellm: {}\n", 1)
	reg, err := llmwire.NewRegistry([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func TestAskSendsWhatIsAsked(t *testing.T) {
	srv := llmwiretest.NewServer(t)
	srv.SetReply(`{"ok":true}`)
	c, err := New(Options{Model: llmwiretest.ChatModel, ReasoningEffort: llmwiretest.DeepSent,
		Registry: llmwiretest.Registry(), Env: srv.Lookup, Logger: discard})
	if err != nil {
		t.Fatal(err)
	}
	content, cost, outcome, err := c.Ask(t.Context(), "SYSTEM", "USER", testSchema())
	if err != nil || outcome != OutcomeOK || content != `{"ok":true}` {
		t.Fatalf("Ask = %q, %v, %v", content, outcome, err)
	}
	last := srv.Last()
	if last.Model() != llmwiretest.ChatModel || !last.Stream() || last.Reasoning() != llmwiretest.DeepSent {
		t.Errorf("model %q stream %v reasoning %q", last.Model(), last.Stream(), last.Reasoning())
	}
	msgs, _ := last.Body["messages"].([]any)
	role := func(i int) string { m, _ := msgs[i].(map[string]any); return fmt.Sprint(m["role"], ":", m["content"]) }
	if len(msgs) != 2 || role(0) != "system:SYSTEM" || role(1) != "user:USER" {
		t.Errorf("messages = %v", msgs)
	}
	rf, _ := last.Body["response_format"].(map[string]any)
	js, _ := rf["json_schema"].(map[string]any)
	if rf["type"] != "json_schema" || js["name"] != "answer" || js["strict"] != true || js["schema"] == nil {
		t.Errorf("response_format = %v", rf)
	}
	if !cost.Answered || cost.Profile != llmwiretest.ChatModel || cost.ReasoningSent != llmwiretest.DeepSent ||
		cost.FinishReason != "stop" || deref(cost.InputTokens) != 10 || deref(cost.OutputTokens) != 5 || !cost.Priced() {
		t.Errorf("cost = %+v", cost)
	}
	if c.Model() != llmwiretest.ChatModel || c.CallTimeout() != DefaultCallTimeout {
		t.Errorf("model %q timeout %v", c.Model(), c.CallTimeout())
	}
}

func deref(p *int64) int64 {
	if p == nil {
		return -1
	}
	return *p
}

// An unset level asks for the balanced one.
func TestAskBalancedByDefault(t *testing.T) {
	srv := llmwiretest.NewServer(t)
	c, err := New(Options{Model: llmwiretest.ChatModel, Registry: llmwiretest.Registry(), Env: srv.Lookup, Logger: discard})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := c.Ask(t.Context(), "s", "u", testSchema()); err != nil {
		t.Fatal(err)
	}
	if got := srv.Last().Reasoning(); got != llmwiretest.BalancedSent {
		t.Errorf("reasoning = %q, want %q", got, llmwiretest.BalancedSent)
	}
}

// The team's key answers the gateway's key variable, over the shared one.
func TestTeamKeyGoesToTheGateway(t *testing.T) {
	srv := llmwiretest.NewServer(t)
	env := map[string]string{
		"LLMWIRE_LITELLM_BASE_URL":    srv.URL,
		"LLMWIRE_LITELLM_API_KEY":     sharedKey,
		llmwire.GatewayModelsEnv:      llmwiretest.ChatModel + "=team-alias",
		"LLMWIRE_LLMWIRETEST_API_KEY": "vendor-key-for-tests",
	}
	for name, c := range map[string]struct{ key, want string }{
		"team key":    {teamKey, "Bearer " + teamKey},
		"no team key": {"", "Bearer " + sharedKey},
	} {
		t.Run(name, func(t *testing.T) {
			cl, err := New(Options{Model: llmwiretest.ChatModel, APIKey: c.key, ReasoningEffort: "high",
				Registry: gatewayRegistry(t), Env: envOf(env), Logger: discard})
			if err != nil {
				t.Fatal(err)
			}
			_, cost, outcome, err := cl.Ask(t.Context(), "s", "u", testSchema())
			if err != nil || outcome != OutcomeOK {
				t.Fatalf("Ask: %v %v", outcome, err)
			}
			last := srv.Last()
			if got := last.Header.Get("Authorization"); got != c.want {
				t.Errorf("Authorization = %q, want %q", got, c.want)
			}
			if last.Model() != "team-alias" {
				t.Errorf("model on the wire = %q, want the gateway alias", last.Model())
			}
			// A gateway route carries no table price, and a stream no cost
			// header: unpriced, never zero.
			if cost.Priced() || cost.Profile != llmwiretest.ChatModel {
				t.Errorf("cost = %+v", cost)
			}
		})
	}
}

// Only a fresh client behind the gateway asks for its response cache to be
// skipped: production keeps it, and a vendor may refuse the unknown field.
func TestFreshSkipsTheGatewaysResponseCache(t *testing.T) {
	srv := llmwiretest.NewServer(t)
	gateway := envOf(map[string]string{
		"LLMWIRE_LITELLM_BASE_URL": srv.URL,
		"LLMWIRE_LITELLM_API_KEY":  sharedKey,
		llmwire.GatewayModelsEnv:   llmwiretest.ChatModel + "=team-alias",
	})
	for name, c := range map[string]struct {
		env   func(string) (string, bool)
		fresh bool
		want  string
	}{
		"fresh behind the gateway": {gateway, true, "map[no-cache:true]"},
		"gateway":                  {gateway, false, "<nil>"},
		"fresh at the vendor":      {srv.Lookup, true, "<nil>"},
	} {
		t.Run(name, func(t *testing.T) {
			cl, err := New(Options{Model: llmwiretest.ChatModel, Registry: gatewayRegistry(t), Env: c.env, Logger: discard})
			if err != nil {
				t.Fatal(err)
			}
			if c.fresh {
				cl = cl.Fresh()
			}
			if _, _, _, err := cl.Ask(t.Context(), "s", "u", testSchema()); err != nil {
				t.Fatal(err)
			}
			if got := fmt.Sprint(srv.Last().Body["cache"]); got != c.want {
				t.Errorf("cache = %s, want %s", got, c.want)
			}
		})
	}
}

func TestNewRefuses(t *testing.T) {
	srv := llmwiretest.NewServer(t)
	for name, c := range map[string]struct {
		opt  Options
		want string
	}{
		"no model":      {Options{}, "model is required"},
		"unknown model": {Options{Model: "no-such-model"}, "no-such-model"},
		// Not routed: the team key would go unused and the vendor key be
		// billed.
		"team key without route": {Options{Model: llmwiretest.ChatModel, APIKey: teamKey}, llmwire.GatewayModelsEnv},
		"level not listed":       {Options{Model: llmwiretest.ChatModel, ReasoningEffort: "max"}, "not accepted"},
		"reasoning off":          {Options{Model: llmwiretest.ChatModel, ReasoningEffort: "none"}, "switches reasoning off"},
		"no reasoning":           {Options{Model: llmwiretest.EmbedModel}, "embed"},
	} {
		t.Run(name, func(t *testing.T) {
			c.opt.Registry, c.opt.Env, c.opt.Logger = llmwiretest.Registry(), srv.Lookup, discard
			_, err := New(c.opt)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want one naming %q", err, c.want)
			}
		})
	}
	// A missing key with a team key set hints at the gateway list.
	_, err := New(Options{Model: llmwiretest.ChatModel, APIKey: teamKey, Registry: llmwiretest.Registry(),
		Env: envOf(nil), Logger: discard})
	if err == nil || !strings.Contains(err.Error(), "team key is a gateway key") {
		t.Errorf("err = %v", err)
	}
	// xAI's own API answers a refused key with a 400, no ErrAuth.
	_, err = New(Options{Model: "grok-4.7", Env: envOf(map[string]string{"LLMWIRE_XAI_API_KEY": "fake"}), Logger: discard})
	if err == nil || !strings.Contains(err.Error(), "only through the gateway") {
		t.Errorf("err = %v", err)
	}
}

// The built-in registry knows the profile teams.example.yaml names.
func TestCheckProfileDefaultRegistry(t *testing.T) {
	if _, err := CheckProfile(nil, "mimo-v2.6-pro", "high"); err != nil {
		t.Error(err)
	}
	if _, err := CheckProfile(nil, "text-embedding-3-small", ""); err == nil {
		t.Error("an embedding model passed")
	}
	if _, err := CheckProfile(nil, "claude-opus", ""); err == nil || !strings.Contains(err.Error(), "names no version") {
		t.Errorf("a name without a version: %v", err)
	}
}

// fakeServer is an endpoint that answers every call with handler, for the
// failures llmwiretest's fake never sends.
func fakeClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	c, err := New(Options{Model: llmwiretest.ChatModel, Registry: llmwiretest.Registry(), Logger: discard,
		Env: envOf(map[string]string{"LLMWIRE_LLMWIRETEST_BASE_URL": srv.URL, "LLMWIRE_LLMWIRETEST_API_KEY": "fake"})})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func status(code int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}
}

func TestAskFailures(t *testing.T) {
	for name, c := range map[string]struct {
		handler http.HandlerFunc
		want    Outcome
	}{
		"server error": {status(http.StatusInternalServerError, `{"error":{"message":"boom"}}`), OutcomeError},
		"rate limit":   {status(http.StatusTooManyRequests, `{"error":{"message":"slow down","code":"429"}}`), OutcomeRateLimited},
		"budget cap": {status(http.StatusTooManyRequests,
			`{"error":{"message":"Budget has been exceeded","type":"budget_exceeded"}}`), OutcomeError},
		"too large": {status(http.StatusRequestEntityTooLarge, `{"error":{"message":"too big"}}`), OutcomeTooLarge},
		"overflow": {status(http.StatusBadRequest,
			`{"error":{"message":"This model's maximum context length is 8192 tokens"}}`), OutcomeTooLarge},
	} {
		t.Run(name, func(t *testing.T) {
			content, cost, outcome, err := fakeClient(t, c.handler).Ask(t.Context(), "s", "u", testSchema())
			if outcome != c.want || err == nil || content != "" {
				t.Errorf("outcome = %v (%v), want %v", outcome, err, c.want)
			}
			if cost.Answered || cost.Profile != llmwiretest.ChatModel {
				t.Errorf("an unanswered call: %+v", cost)
			}
		})
	}
}

// A stream cut after its usage arrived was paid for: recorded like an
// answer, the outcome an error.
func TestAskCutStreamIsPaid(t *testing.T) {
	c := fakeClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, `data: {"choices":[{"delta":{"content":"{\"ok\""}}],`+
			`"usage":{"prompt_tokens":7,"completion_tokens":3,"total_tokens":10}}`+"\n\n")
	})
	_, cost, outcome, err := c.Ask(t.Context(), "s", "u", testSchema())
	if outcome != OutcomeError || err == nil {
		t.Fatalf("outcome = %v, err = %v", outcome, err)
	}
	if !cost.Answered || deref(cost.InputTokens) != 7 {
		t.Errorf("cost = %+v", cost)
	}
}

func TestClassifyCallError(t *testing.T) {
	expired, cancel := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer cancel()
	for name, c := range map[string]struct {
		ctx  context.Context
		err  error
		want Outcome
	}{
		"call cap":       {context.Background(), fmt.Errorf("x: %w", llmwire.ErrCallCap), OutcomeTimedOut},
		"headers":        {context.Background(), llmwire.ErrNoResponseHeaders, OutcomeTimedOut},
		"idle":           {context.Background(), llmwire.ErrStreamIdle, OutcomeTimedOut},
		"own deadline":   {expired, errors.New("x"), OutcomeTimedOut},
		"deadline":       {context.Background(), context.DeadlineExceeded, OutcomeTimedOut},
		"in-band code":   {context.Background(), &llmwire.APIError{Code: rateLimitCode}, OutcomeRateLimited},
		"in-band 429":    {context.Background(), &llmwire.APIError{Code: "429"}, OutcomeRateLimited},
		"in-band type":   {context.Background(), &llmwire.APIError{Type: "throttling_error"}, OutcomeRateLimited},
		"in-band other":  {context.Background(), &llmwire.APIError{StatusCode: 500, Code: "429"}, OutcomeError},
		"429":            {context.Background(), &llmwire.RateLimitError{APIError: &llmwire.APIError{StatusCode: 429, Class: llmwire.ErrRateLimited}}, OutcomeRateLimited},
		"overflow frame": {context.Background(), &llmwire.APIError{Code: "context_window_exceeded"}, OutcomeTooLarge},
		"other 400":      {context.Background(), &llmwire.APIError{StatusCode: 400, Message: "bad"}, OutcomeError},
		"other 500":      {context.Background(), &llmwire.APIError{StatusCode: 500, Message: "context length"}, OutcomeError},
		"plain":          {context.Background(), errors.New("dial"), OutcomeError},
	} {
		if got := classifyCallError(c.ctx, c.err); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

func TestOutcomeStrings(t *testing.T) {
	want := map[Outcome]string{OutcomeOK: "ok", OutcomeTimedOut: "timed_out", OutcomeTooLarge: "too_large",
		OutcomeUnparseable: "unparseable", OutcomeError: "error", OutcomeRateLimited: "rate_limited"}
	for o, s := range want {
		if o.String() != s {
			t.Errorf("%d = %q, want %q", o, o.String(), s)
		}
	}
}

func TestWarningLines(t *testing.T) {
	if warningLines(nil) != nil {
		t.Error("no warnings is nil")
	}
	got := warningLines([]llmwire.Warning{{Kind: llmwire.WarningKind("k"), Feature: "f", Details: "d"}})
	if len(got) != 1 || got[0] != "k f: d" {
		t.Errorf("got %q", got)
	}
}
