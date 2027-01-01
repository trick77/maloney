// Package llm is the model client: one per team, a thin layer over llmwire
// that sends one system and one user message under a strict JSON schema and
// returns the answer with its cost and how the call ended. One call, no
// retry, no tools, no agent loop.
package llm

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/trick77/toolkit/llmwire"
)

// Client is one team's model client. Safe for concurrent use: llmwire's
// Client guards its own state.
type Client struct {
	wire    *llmwire.Client
	model   string
	effort  string
	timeout time.Duration
	// gateway is whether the model is routed through the gateway.
	gateway bool
	// extra is sent in every request's body, nil for nothing.
	extra map[string]any
}

// Options is what a team's client is built from.
type Options struct {
	// Model is an llmwire profile id, never a gateway alias.
	Model string
	// ReasoningEffort is the level every call asks for. Empty means the
	// model's balanced level. CheckProfile checks a set level against the
	// profile.
	ReasoningEffort string
	// APIKey is the team's own key on the gateway, empty for none. It is
	// answered to llmwire through Config.Lookup as the gateway's key
	// variable, never set as Config.APIKey: FromEnv refuses a key set
	// directly on a gateway-routed model, and the only host it may reach is
	// the gateway, so a model not routed there is refused (New).
	APIKey string
	// Registry holds the profiles. Nil means llmwire's built-in one; tests
	// pass llmwiretest's.
	Registry *llmwire.Registry
	// Env is where llmwire reads its settings (vendor keys, the gateway's
	// URL, key and model list). Nil means the process environment.
	Env func(string) (string, bool)
	// CallTimeout caps one call's wall-clock time. 0 means
	// DefaultCallTimeout.
	CallTimeout time.Duration
	// Logger gets llmwire's one line per call (never prompt, answer or
	// key). Nil means slog.Default().
	Logger *slog.Logger
}

// DefaultCallTimeout caps one call when Options.CallTimeout is 0. A scan
// chunk is a large prompt to a reasoning model: minutes, not seconds.
const DefaultCallTimeout = 10 * time.Minute

// HeaderTimeout bounds the wait for a stream's headers: a host may open the
// stream only once the model has a first token, which a long prompt and
// hidden reasoning put minutes off. IdleTimeout bounds a started stream's
// silence, reasoning deltas re-arming it, so a stalled stream ends there,
// not at the call cap. The gateway gives up on a silent connection at 300 s;
// both sit under it, so llmwire's named bound fires first: at 300 s the
// gateway's cut won the race, read as a broken stream instead of a timeout.
// llmwire's 60s and 90s defaults cut a reasoning model before its first
// token.
const (
	HeaderTimeout = 4*time.Minute + 30*time.Second
	IdleTimeout   = 4*time.Minute + 30*time.Second
)

// gatewayAPIKeyEnv is the variable llmwire reads a gateway-routed model's
// key from. A team with its own key answers it with that key.
//
//nolint:gosec // G101: the name of an env var, not a key
const gatewayAPIKeyEnv = "LLMWIRE_LITELLM_API_KEY"

// needs is what a scan or judge call asks of a model: strict JSON-schema
// output, which is what makes the answer parseable, and a stream, which
// every call is.
var needs = llmwire.Needs{JSONSchema: true, Streaming: true}

// New builds a team's client. No network: llmwire resolves host and key
// from the environment and the profile.
//
// Config.BaseURL stays empty: FromEnv skips gateway routing when it is set.
// With no APIKey, llmwire's own resolution applies: a model listed in
// LLMWIRE_LITELLM_MODELS goes to the gateway with LLMWIRE_LITELLM_API_KEY,
// any other to its vendor with LLMWIRE_<VENDOR>_API_KEY.
func New(opt Options) (*Client, error) {
	if strings.TrimSpace(opt.Model) == "" {
		return nil, fmt.Errorf("llm: model is required")
	}
	env := opt.Env
	if env == nil {
		env = os.LookupEnv
	}
	timeout := opt.CallTimeout
	if timeout <= 0 {
		timeout = DefaultCallTimeout
	}
	wire, err := llmwire.FromEnv(opt.Model, llmwire.Config{
		CallTimeout:   timeout,
		HeaderTimeout: HeaderTimeout,
		IdleTimeout:   IdleTimeout,
		Logger:        opt.Logger,
		Lookup:        teamLookup(opt.APIKey, env),
		Registry:      opt.Registry,
	})
	if err != nil {
		if opt.APIKey != "" {
			return nil, fmt.Errorf("llm: build client for %s (the team key is a gateway key: list the model in %s): %w",
				opt.Model, llmwire.GatewayModelsEnv, err)
		}
		return nil, fmt.Errorf("llm: build client for %s: %w", opt.Model, err)
	}
	// FromEnv has rewritten the registry with the gateway routes.
	p, err := CheckProfile(wire.Registry(), opt.Model, opt.ReasoningEffort)
	if err != nil {
		return nil, err
	}
	// A model the gateway does not serve never asks for the gateway's key:
	// the team's key would go unused and the vendor key be billed instead.
	if opt.APIKey != "" && p.Gateway == "" {
		return nil, fmt.Errorf("llm: model %q is not routed through the gateway, so the team key cannot be used: add it to %s",
			opt.Model, llmwire.GatewayModelsEnv)
	}
	// xAI answers a refused key like a bad request (400 invalid-argument), so
	// a revoked key would count against every repo until its scan is abandoned.
	if p.Provider == "xai" && p.Gateway == "" {
		return nil, fmt.Errorf("llm: model %q runs only through the gateway, xAI's own API does not tell a refused key apart: add it to %s",
			opt.Model, llmwire.GatewayModelsEnv)
	}
	return &Client{wire: wire, model: opt.Model, effort: opt.ReasoningEffort, timeout: timeout,
		gateway: p.Gateway != ""}, nil
}

// Fresh is the client with every answer generated anew: a LiteLLM gateway
// with its response cache on answers an identical request with the stored
// answer, which makes an eval's samples, and its next run, copies of one. The
// provider's prompt cache stays in use: it reuses the input alone.
//
// The field is LiteLLM's own, so a vendor's host never gets it.
func (c *Client) Fresh() *Client {
	fresh := *c
	if c.gateway {
		fresh.extra = map[string]any{"cache": map[string]any{"no-cache": true}}
	}
	return &fresh
}

// teamLookup answers the gateway's key variable with the team's key and
// delegates everything else, so per-team keys need no llmwire change. No
// other key variable is answered: the team's gateway key never goes to a
// vendor's host.
func teamLookup(apiKey string, env func(string) (string, bool)) func(string) (string, bool) {
	return func(name string) (string, bool) {
		if name == gatewayAPIKeyEnv && apiKey != "" {
			return apiKey, true
		}
		return env(name)
	}
}

// CheckProfile checks, without the network, that the model can run the
// scan: a chat profile in reg with strict JSON-schema output and streaming,
// that reasons, at the given level when one is set. A level is one the
// profile lists, and never "none", llmwire's spelling of reasoning off.
// Empty asks for the balanced level, which a model that names none and
// reasons only when asked does not have.
//
// The name is a profile's own id: a line's name (claude-opus) moves to the
// next model with an llmwire update, and calls and eval runs stored under it
// would mix models.
func CheckProfile(reg *llmwire.Registry, model, effort string) (*llmwire.Profile, error) {
	if reg == nil {
		reg = llmwire.Default()
	}
	p, err := reg.Require(model, needs)
	if err != nil {
		return nil, fmt.Errorf("model %q: %w", model, err)
	}
	switch {
	case p.ID != model:
		return nil, fmt.Errorf("model %q names no version: set %q", model, p.ID)
	case !p.Reasoning.Supported:
		return nil, fmt.Errorf("model %q does not reason, and the scan needs a reasoning model", model)
	case effort == "none":
		return nil, fmt.Errorf("reasoning_effort %q switches reasoning off on %s, and the scan needs it", effort, model)
	case effort != "" && !p.Reasoning.Accepts(effort):
		if len(p.Reasoning.EffortValues) == 0 {
			return nil, fmt.Errorf("reasoning_effort %q: model %q takes no named level", effort, model)
		}
		return nil, fmt.Errorf("reasoning_effort %q is not accepted by %s (accepted: %s)",
			effort, model, strings.Join(p.Reasoning.EffortValues, ", "))
	case effort == "" && p.Reasoning.Balanced == "" && !p.Reasoning.EnabledByDefault:
		return nil, fmt.Errorf("model %q reasons only when asked and names no balanced level: set reasoning_effort", model)
	}
	return p, nil
}

// Model is the llmwire profile id this client was built for.
func (c *Client) Model() string { return c.model }

// CallTimeout is the wall-clock cap armed on every call.
func (c *Client) CallTimeout() time.Duration { return c.timeout }

// reasoning is the reasoning request every call carries: the set level, or
// the model's balanced one, never the minimal one (on some models that is
// thinking switched off).
func (c *Client) reasoning() llmwire.ReasoningRequest {
	if c.effort == "" {
		return llmwire.ReasoningBalanced()
	}
	return llmwire.ReasoningEffort(c.effort)
}

// Schema is a strict JSON schema the answer must follow, under its name on
// the wire.
type Schema struct {
	Name   string
	Schema map[string]any
}

// Ask sends one system and one user message with the schema as a strict
// response format: one call, no retry. On OutcomeOK it returns the answer's
// content; otherwise the error says why, and the cost is what a cut stream
// was paid (the zero CallCost when nothing was reported). The cost carries
// the profile id either way.
func (c *Client) Ask(ctx context.Context, system, user string, schema Schema) (string, CallCost, Outcome, error) {
	req := llmwire.ChatRequest{
		Model:     c.model,
		Reasoning: c.reasoning(),
		Messages:  []llmwire.Message{llmwire.System(system), llmwire.User(user)},
		ResponseFormat: llmwire.ResponseFormat{
			Kind:   llmwire.FormatJSONSchema,
			Name:   schema.Name,
			Schema: schema.Schema,
			Strict: true,
		},
		ExtraBody: c.extra,
	}
	resp, warnings, err := c.chat(ctx, req)
	if err != nil {
		cost := paid(resp, warnings)
		cost.Profile = c.model
		return "", cost, classifyCallError(ctx, err), err
	}
	cost := costOf(resp, warnings)
	cost.Profile = c.model
	return resp.Content, cost, OutcomeOK, nil
}

// chat is every call: one ChatStream, read to its end. Streamed because the
// gateway cuts a call that sends no byte for 300 s, and a call without
// streaming sends nothing until the whole answer is written.
//
// The result comes back with the error too, nil only when the stream never
// opened: a stream cut after its usage arrived was paid for (see paid).
func (c *Client) chat(ctx context.Context, req llmwire.ChatRequest) (*llmwire.StreamResult, []llmwire.Warning, error) {
	stream, warnings, err := c.wire.ChatStream(ctx, req)
	if err != nil {
		return nil, warnings, err
	}
	defer func() { _ = stream.Close() }()
	res, err := stream.Collect(nil)
	// The stream's warnings are the union: validation's and its own.
	return &res, stream.Warnings(), err
}
