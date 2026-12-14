package llm

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/trick77/toolkit/llmwire"
)

// Outcome says how a call ended; its String is what calls.outcome stores.
type Outcome int

const (
	// OutcomeOK is an answer that came back, and for a caller that parses
	// it, parsed.
	OutcomeOK Outcome = iota
	// OutcomeTimedOut is the call cap, the header bound or the idle bound
	// firing, or the caller's own deadline.
	OutcomeTimedOut
	// OutcomeTooLarge is the prompt exceeding the model's real limit: a 413,
	// or a 400 naming an overflow.
	OutcomeTooLarge
	// OutcomeUnparseable is an empty or non-JSON answer, or one missing what
	// the schema requires, a refusal included. Set by the caller that parses.
	OutcomeUnparseable
	// OutcomeError is anything else: a dial failure, a 5xx, a 401, a stream
	// cut before it finished, a key's budget cap.
	OutcomeError
	// OutcomeRateLimited is the gateway's rate limit: a 429, or the same
	// refusal as an error frame inside an open stream.
	OutcomeRateLimited
)

func (o Outcome) String() string {
	switch o {
	case OutcomeOK:
		return "ok"
	case OutcomeTimedOut:
		return "timed_out"
	case OutcomeTooLarge:
		return "too_large"
	case OutcomeUnparseable:
		return "unparseable"
	case OutcomeRateLimited:
		return "rate_limited"
	default:
		return "error"
	}
}

// classifyCallError maps a failed call to an outcome.
//
// llmwire applies the call timeout to a context it derives itself, so the
// caller's ctx.Err() stays nil and its sentinels never unwrap to
// context.DeadlineExceeded. A stream fails on one of three bounds: the call
// cap, the headers (ErrNoResponseHeaders) or a silence past IdleTimeout
// (ErrStreamIdle). All are the model being too slow and all read as a
// timeout, or a hung model is reported as a generic error.
func classifyCallError(ctx context.Context, err error) Outcome {
	if isOverflow(err) {
		return OutcomeTooLarge
	}
	if isRateLimited(err) {
		return OutcomeRateLimited
	}
	if errors.Is(err, llmwire.ErrCallCap) || errors.Is(err, llmwire.ErrNoResponseHeaders) ||
		errors.Is(err, llmwire.ErrStreamIdle) {
		return OutcomeTimedOut
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return OutcomeTimedOut
	}
	return OutcomeError
}

// rateLimitCode is the provider's code for a rate limit sent inside a 2xx
// stream. llmwire classifies such a frame (status 0) as ErrUpstream; only
// APIError.Code tells it apart.
const rateLimitCode = "rate_limit_exceeded"

// The LiteLLM proxy's spelling of a rate limit inside a 2xx stream:
// {"code":"429","type":"throttling_error"}.
const (
	rateLimitInBandCode = "429"
	rateLimitInBandType = "throttling_error"
)

// isRateLimited reports whether an error is the gateway's rate limit: a 429
// (llmwire.ErrRateLimited), an error frame carrying rateLimitCode, or an
// in-band (status 0) frame in the LiteLLM proxy's spelling. A LiteLLM budget
// cap also arrives as a 429 (type "budget_exceeded"): it is excluded by its
// marker and stays OutcomeError, since waiting does not lift it.
func isRateLimited(err error) bool {
	var api *llmwire.APIError
	if errors.As(err, &api) && isBudgetCap(api) {
		return false
	}
	if errors.Is(err, llmwire.ErrRateLimited) {
		return true
	}
	if api == nil {
		return false
	}
	if api.Code == rateLimitCode {
		return true
	}
	return api.StatusCode == 0 && (api.Code == rateLimitInBandCode || api.Type == rateLimitInBandType)
}

// isBudgetCap reports whether an API error is a key's budget cap: "budget"
// in its code, type or message, any case.
func isBudgetCap(api *llmwire.APIError) bool {
	body := strings.ToLower(api.Code + " " + api.Type + " " + api.Message)
	return strings.Contains(body, "budget")
}

// contextOverflowMarkers identify a 400 that is really an overflow: the
// backstop for a model whose real limit is below the chunk budget.
var contextOverflowMarkers = []string{
	"context length",
	"context window",
	"context_length_exceeded",
	"context_window_exceeded",
}

// isOverflow reports whether an error is a context-window overflow: a 413,
// or a 400 whose body names one of the markers, or the same refusal as an
// error frame inside an open stream (status 0: the 200 was already sent).
func isOverflow(err error) bool {
	var api *llmwire.APIError
	if !errors.As(err, &api) {
		return false
	}
	if api.StatusCode == http.StatusRequestEntityTooLarge {
		return true
	}
	if api.StatusCode != http.StatusBadRequest && api.StatusCode != 0 {
		return false
	}
	body := strings.ToLower(api.Message + " " + api.Code + " " + api.Type + " " + api.Param)
	for _, marker := range contextOverflowMarkers {
		if strings.Contains(body, marker) {
			return true
		}
	}
	return false
}
