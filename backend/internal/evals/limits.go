package evals

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/trick77/toolkit/llmwire"

	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
)

// Limits end a run before its next call; 0 is no limit. The dollars are those
// of the answered calls, so the calls in flight can go over them.
type Limits struct {
	Calls   int
	NanoUSD int64
}

// EstimateCalls is what an unpadded run of cases makes when each scan finds
// what is expected: every scan, a judge call on each scan of a case with
// expected flaws or of a twin, whose real files nearly always yield a finding,
// the fix call and the scan after it for each critical entry, the judge alone
// once per case with claims, and once more per case with findings to recheck,
// which get no fix call. Redraws, a judge's further rounds, findings on a
// control and the fix calls for critical findings beyond the expected come on
// top; a scan that keeps nothing (no judge), a missed entry or one without a
// valid proposal makes fewer.
func EstimateCalls(cases []Case, samples int) int {
	return estimateCalls(cases, samples, 1, true)
}

// estimateCalls is EstimateCalls for a run that scans each seeded case at
// positions places (1 unpadded, len(Positions) padded; a control is never
// padded), with or without the fix calls: older runs made none.
func estimateCalls(cases []Case, samples, positions int, fixes bool) int {
	n := 0
	for _, c := range cases {
		if c.judgedAlone() {
			n++
		}
		if len(c.Recheck) > 0 {
			n++
		}
		if c.Control() {
			n += samples
			if c.Twin() {
				n += samples
			}
			continue
		}
		perAnswer := 2 // the scan and its judge
		// As proposeFixes, for findings that quote the entries' own lines. One
		// outside the scan's categories is judged and patched like any other.
		cands, exps := aloneCandidates(Case{Files: c.Files, Expected: c.Expected})
		for i, e := range exps {
			if fixes && e.Critical && !scan.FixWithheld(cands[i].Finding) {
				perAnswer += 2
			}
		}
		n += positions * samples * perAnswer
	}
	return n
}

// ErrNoPrice ends a run with a limit on its dollars at the first answer that
// came without a price.
var ErrNoPrice = errors.New("a call was answered without a price, so its dollars cannot be limited")

// StoppedError is a run that was cut short, and how far it got.
type StoppedError struct {
	Why     error
	Calls   int
	NanoUSD int64
	// Answers are the scans that had answered, of Of.
	Answers, Of int
}

func (e *StoppedError) Error() string {
	return fmt.Sprintf("stopped, %v; %d calls made, %.4f USD, %d of %d scans answered", e.Why, e.Calls, float64(e.NanoUSD)/1e9, e.Answers, e.Of)
}

func (e *StoppedError) Unwrap() error { return e.Why }

// guard counts the calls it passes on and ends the run at its limits.
type guard struct {
	asker  scan.Asker
	limits Limits
	stop   context.CancelCauseFunc

	mu    sync.Mutex
	calls int
	nano  int64
	done  error
	// cut is set once a scan or a call is missing: skipped, refused, or ended
	// with ctx. ctx's end alone says nothing, it can come after the last answer.
	cut bool
}

// cutShort and isCut are for a nil guard too, a run without limits: never cut.
func (g *guard) cutShort() {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.cut = true
}

func (g *guard) isCut() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cut
}

func (g *guard) Ask(ctx context.Context, system, user string, schema llm.Schema) (string, llm.CallCost, llm.Outcome, error) {
	err := context.Cause(ctx)
	if err == nil {
		err = g.take()
	}
	if err != nil {
		return "", llm.CallCost{}, llm.OutcomeError, err
	}
	content, cost, outcome, err := g.asker.Ask(ctx, system, user, schema)
	g.book(cost)
	return content, cost, outcome, err
}

// take counts one more call, or ends the run in its place.
func (g *guard) take() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case g.done != nil:
	case g.limits.Calls > 0 && g.calls >= g.limits.Calls:
		g.end(fmt.Errorf("the limit of %d calls is reached", g.limits.Calls))
	case g.limits.NanoUSD > 0 && g.nano >= g.limits.NanoUSD:
		g.end(fmt.Errorf("the limit of %.2f USD is reached", float64(g.limits.NanoUSD)/1e9))
	default:
		g.calls++
	}
	return g.done
}

func (g *guard) book(cost llm.CallCost) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.nano += deref(cost.NanoUSD)
	if g.done == nil && g.limits.NanoUSD > 0 && cost.Answered && !cost.Priced() {
		g.end(ErrNoPrice)
	}
}

func (g *guard) end(why error) {
	g.done = why
	g.stop(why)
}

func (g *guard) stopped(why error, answers, of int) *StoppedError {
	g.mu.Lock()
	defer g.mu.Unlock()
	return &StoppedError{Why: why, Calls: g.calls, NanoUSD: g.nano, Answers: answers, Of: of}
}

// publicErr is what a report says of a failed call: its kind and status, never
// the network's or the gateway's own words. Those name hosts, keys and
// accounts, and a report is made to be published.
func publicErr(err error) string {
	kind := "unknown failure"
	var op *net.OpError
	if errors.As(err, &op) {
		kind = "connection failed"
	}
	for _, known := range []error{llmwire.ErrAuth, llmwire.ErrRateLimited, llmwire.ErrBadRequest, llmwire.ErrMalformedResponse,
		llmwire.ErrResponseShape, llmwire.ErrNoResponseHeaders, llmwire.ErrStreamIdle, llmwire.ErrCallCap,
		context.DeadlineExceeded, context.Canceled, llmwire.ErrUpstream} {
		if errors.Is(err, known) {
			kind = known.Error()
			break
		}
	}
	var api *llmwire.APIError
	if errors.As(err, &api) && api.StatusCode != 0 {
		return fmt.Sprintf("status %d, %s", api.StatusCode, kind)
	}
	return kind
}
