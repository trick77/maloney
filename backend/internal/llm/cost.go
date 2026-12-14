package llm

import (
	"fmt"
	"time"

	"github.com/trick77/toolkit/llmwire"
)

// CallCost is what one call cost and what the endpoint said about it, one
// field per column of the calls table. Every token and cost field is nil
// when the endpoint did not report it, never zero.
type CallCost struct {
	// Answered is false when nothing was reported (a timeout or transport
	// error before the usage arrived): then every field below but Profile
	// and Warnings is empty.
	Answered bool
	// Profile is the llmwire profile id the call ran on.
	Profile string
	// Model is what answered, as the response named it: empty on a stream,
	// which names none of its own. The deployment is in Deployment.
	Model string
	// Deployment is the deployment the gateway ran (`azure/gpt-5.5`).
	Deployment string
	// ReasoningSent is the reasoning setting llmwire put on the wire.
	ReasoningSent string
	FinishReason  string
	// CallID is the id the gateway logged the call under: the handle for
	// matching an unpriced or failed call to the gateway's own log.
	CallID string
	// GatewayVersion is the LiteLLM version that answered.
	GatewayVersion string

	// InputTokens includes the cache lanes; InputUncachedTokens is the part
	// served from neither. OutputTokens includes ReasoningTokens.
	InputTokens         *int64
	InputUncachedTokens *int64
	CacheReadTokens     *int64
	CacheWriteTokens    *int64
	OutputTokens        *int64
	ReasoningTokens     *int64

	// NanoUSD is the call's cost in billionths of a dollar: the gateway's
	// figure behind a gateway, the vendor's list rate on a vendor route; nil
	// when unpriced.
	NanoUSD *int64
	// The gateway's split of NanoUSD by component; nil when it sent none,
	// which on a stream is always. Input is the uncached part only;
	// Reasoning is inside Output, never added.
	CostInputNanoUSD      *int64
	CostCacheReadNanoUSD  *int64
	CostCacheWriteNanoUSD *int64
	CostOutputNanoUSD     *int64
	CostReasoningNanoUSD  *int64
	CostToolUsageNanoUSD  *int64
	// KeySpendNanoUSD is what the key has spent in total as of this call: a
	// gauge, never summed.
	KeySpendNanoUSD *int64

	Headers time.Duration
	Total   time.Duration
	// Warnings are llmwire's, "<kind> <feature>: <details>".
	Warnings []string
}

// Priced reports whether the call carried a usable cost.
func (c CallCost) Priced() bool { return c.NanoUSD != nil }

// costOf is an answered call's cost with llmwire's warnings on it, the one
// place that pairs them: an unpriced call's row then says why.
func costOf(res *llmwire.StreamResult, warnings []llmwire.Warning) CallCost {
	u, g := res.Usage, res.Gateway
	out := CallCost{
		Answered:              true,
		Deployment:            g.ModelName,
		ReasoningSent:         res.ReasoningSent,
		FinishReason:          res.FinishReason,
		CallID:                g.CallID,
		GatewayVersion:        g.Version,
		InputTokens:           u.Input.Total,
		InputUncachedTokens:   u.Input.NoCache,
		CacheReadTokens:       u.Input.CacheRead,
		CacheWriteTokens:      u.Input.CacheWrite,
		OutputTokens:          u.Output.Total,
		ReasoningTokens:       u.Output.Reasoning,
		CostInputNanoUSD:      g.Cost.InputNanoUSD,
		CostCacheReadNanoUSD:  g.Cost.CacheReadNanoUSD,
		CostCacheWriteNanoUSD: g.Cost.CacheWriteNanoUSD,
		CostOutputNanoUSD:     g.Cost.OutputNanoUSD,
		CostReasoningNanoUSD:  g.Cost.ReasoningNanoUSD,
		CostToolUsageNanoUSD:  g.Cost.ToolUsageNanoUSD,
		KeySpendNanoUSD:       g.KeySpendNanoUSD,
		Headers:               res.Timing.Headers,
		Total:                 res.Timing.Total,
		Warnings:              warningLines(warnings),
	}
	// Behind a gateway llmwire reports the proxy's figure or Unpriced, never
	// the table; on a vendor route the table's list rate is the figure.
	if u.Cost.Provenance != llmwire.Unpriced {
		n := u.Cost.NanoUSD
		out.NanoUSD = &n
	}
	return out
}

// paid is the cost of a failed call: Answered only when the stream got as
// far as its usage, since then the call was billed and is recorded like an
// answer; otherwise nothing was reported and only the warnings remain.
func paid(res *llmwire.StreamResult, warnings []llmwire.Warning) CallCost {
	if res != nil {
		if n, ok := res.Usage.Total(); ok && n > 0 {
			return costOf(res, warnings)
		}
	}
	return CallCost{Warnings: warningLines(warnings)}
}

// warningLines renders llmwire's warnings for the calls row. Nil for none.
func warningLines(ws []llmwire.Warning) []string {
	var out []string
	for _, w := range ws {
		out = append(out, fmt.Sprintf("%s %s: %s", w.Kind, w.Feature, w.Details))
	}
	return out
}
