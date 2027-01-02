package evals

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/trick77/ship/kit/waittest"
	"github.com/trick77/toolkit/llmwire"

	"github.com/trick77/maloney/internal/llm"
	"github.com/trick77/maloney/internal/scan"
)

// patching is Asker with a valid proposal for every fix call.
type patching struct{ scan.Asker }

func (p patching) Ask(ctx context.Context, system, user string, schema llm.Schema) (string, llm.CallCost, llm.Outcome, error) {
	if schema.Name == scan.FixSchemaName {
		return patch(1, 1, "patched()"), llm.CallCost{Answered: true}, llm.OutcomeOK, nil
	}
	return p.Asker.Ask(ctx, system, user, schema)
}

func TestEstimateCalls(t *testing.T) {
	t.Parallel()
	bait := Case{JudgeCandidates: toy().Expected[:1]}
	secret := critToy()
	secret.Expected[0].Category = scan.CategoryHardcodedSecret
	// 4 cases, two seeded, one of them with an entry to fix, three with claims.
	if got := EstimateCalls([]Case{toy(), secret, bait, {}}, 4); got != 4*4+2*4+2*4+3 {
		t.Errorf("%d calls, want 35", got)
	}
	// A case's two findings to recheck are one call, whatever the samples.
	if got := EstimateCalls([]Case{toyRecheck(), {Recheck: toyRecheck().Recheck}}, 4); got != 2*4+4+2*4+1+2 {
		t.Errorf("%d calls with rechecks, want 23", got)
	}
	// A twin expects nothing either, but its scans count a judge call each.
	twin := bait
	twin.Source = &Source{Fixed: true}
	if got := EstimateCalls([]Case{toy(), twin}, 4); got != 2*4+2*4+2*4+2 {
		t.Errorf("%d calls with a twin, want 26", got)
	}
	// An entry whose own lines may hold a secret gets no fix call either.
	secret = critToy()
	secret.Files[0].Content = strings.Replace(secret.Files[0].Content, "line 11\n", "password = \"hunter2pass\"\n", 1)
	if got := EstimateCalls([]Case{secret}, 4); got != 2*4+1 {
		t.Errorf("%d calls with a secret in the evidence, want 9", got)
	}

	// A run whose model finds what is seeded and nothing else, asks once and
	// proposes a patch for each critical entry.
	distinct := toy()
	distinct.Expected[0].Headline, distinct.Expected[1].Headline = "crit", "minor"
	control := Case{Name: "control", Description: "d", Files: []File{{Path: "c.go", Content: "package c\n"}}}
	small := []Case{distinct, control}
	for _, tc := range []struct {
		name      string
		cases     []Case
		pad       *Pad
		positions int
	}{
		{"unpadded", corpus(t), nil, 1},
		{"padded", small, loadPad(t, checkout(t, 400), padTokens), len(Positions)},
	} {
		asked := &recorder{Asker: patching{fakeAsker{cases: tc.cases}}}
		opt := options(asked)
		opt.Samples, opt.Pad = 2, tc.pad
		want := estimateCalls(tc.cases, 2, tc.positions, true)
		if _, err := Run(t.Context(), opt, tc.cases); err != nil || asked.calls() != want {
			t.Errorf("%s: %d calls, estimated %d; %v", tc.name, asked.calls(), want, err)
		}
	}
}

// As above for the real set, its smaller cases: the whole one takes a minute
// under the race detector. The model knows the vulnerable cases alone: it finds
// nothing in a twin, so the judge call estimated for each of its scans is not
// made.
func TestEstimateCalls_real(t *testing.T) {
	t.Parallel()
	var cases, vulnerable []Case
	outside := false
	for _, c := range realCorpus(t) {
		if size(c) > 24<<10 {
			continue
		}
		cases = append(cases, c)
		if !c.Twin() {
			vulnerable = append(vulnerable, c)
			outside = outside || c.Expected[0].Outside
		}
	}
	if !outside || len(vulnerable) == len(cases) {
		t.Fatalf("%d cases, %d vulnerable, outside the list %v: one kind is missing", len(cases), len(vulnerable), outside)
	}
	asked := &recorder{Asker: patching{fakeAsker{cases: vulnerable}}}
	opt := options(asked)
	// A fix call may show a tenth: every file whole, the patched line 1 too.
	opt.Budget = 10 * 160 << 10
	want := EstimateCalls(cases, 1) - (len(cases) - len(vulnerable))
	r, err := Run(t.Context(), opt, cases)
	if err != nil || asked.calls() != want || r.Totals.FixAsked == 0 || r.Totals.FixChecked != r.Totals.FixAsked {
		t.Errorf("%d calls, estimated %d; %d fix calls, %d patched cases scanned; %v", asked.calls(), want, r.Totals.FixAsked, r.Totals.FixChecked, err)
	}
}

// The estimate, less the calls its comment says a run may not make, is no more
// than what the newest unpadded stored run made on its cases: a judge call for
// each scan of a seeded case that kept nothing, the fix call and the scan after
// it for each critical entry not rated critical, and that scan for each fix
// without a valid proposal. A run from before the fix call is held against the
// estimate without it.
func TestEstimateCalls_storedRun(t *testing.T) {
	t.Parallel()
	runs := storedRuns(t)
	r := runs[slices.IndexFunc(runs, func(r StoredRun) bool { return r.Pad == nil && r.CaseSet() == SetInvented })]
	var cases []Case
	unasked, unfixed := 0, 0
	for _, c := range corpus(t) {
		i := slices.IndexFunc(r.Cases, func(of CaseResult) bool { return of.Case == c.Name })
		if i < 0 {
			continue
		}
		cases = append(cases, c)
		if c.Control() {
			continue
		}
		for _, ch := range r.Cases[i].Chunks {
			for _, s := range ch.Samples {
				if s.Judge == nil || s.Judge.Calls == 0 {
					unasked++
				}
				if !r.FixMeasured {
					continue
				}
				unfixed += 2 * (s.CriticalExpected - len(s.CriticalCaught))
				for _, f := range s.Fixes {
					if f.Entry != "" && f.StillCaught == nil {
						unfixed++
					}
				}
			}
		}
	}
	scans := len(cases) * r.Samples
	if got, made := estimateCalls(cases, r.Samples, 1, r.FixMeasured), r.Spent().Calls; got <= scans || got-unasked-unfixed > made {
		t.Errorf("%d calls estimated for %d scans, %d seeded ones without a judge, %d calls fewer for fixes, run %s made %d",
			got, scans, unasked, unfixed, r.ID, made)
	}
}

// priced answers as asker, each call for nano; nil is no price.
type priced struct {
	scan.Asker
	nano *int64
}

func (p priced) Ask(ctx context.Context, system, user string, schema llm.Schema) (string, llm.CallCost, llm.Outcome, error) {
	content, cost, outcome, err := p.Asker.Ask(ctx, system, user, schema)
	cost.NanoUSD = p.nano
	return content, cost, outcome, err
}

func TestRun_limits(t *testing.T) {
	t.Parallel()
	cases := corpus(t)
	cent := int64(10_000_000)
	all := len(cases) * 2
	for _, tc := range []struct {
		name   string
		limits Limits
		nano   *int64
		why    string // "" is a whole run
		calls  int    // made at the end, 0 for a whole run's
	}{
		{"none reached", Limits{Calls: 10_000, NanoUSD: 1_000_000_000_000}, &cent, "", 0},
		{"calls", Limits{Calls: 7}, nil, "the limit of 7 calls is reached", 7},
		{"dollars", Limits{Calls: 10_000, NanoUSD: 5 * cent}, &cent, "the limit of 0.05 USD is reached", 5},
		{"dollars without a price", Limits{NanoUSD: cent}, nil, ErrNoPrice.Error(), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			asked := &recorder{Asker: priced{fakeAsker{cases: cases}, tc.nano}}
			opt := options(asked)
			opt.Samples, opt.Parallel, opt.Limits = 2, 1, &tc.limits
			r, err := Run(t.Context(), opt, cases)
			if tc.why == "" {
				if err != nil || r.Totals.Cases != len(cases) {
					t.Fatalf("%d cases, %v", r.Totals.Cases, err)
				}
				return
			}
			var stopped *StoppedError
			if !errors.As(err, &stopped) || r.Totals.Cases != 0 {
				t.Fatalf("a stopped run is %+v, %v", r.Totals, err)
			}
			if asked.calls() != tc.calls || stopped.Calls != tc.calls || stopped.Answers == 0 || stopped.Answers >= stopped.Of || stopped.Of != all {
				t.Errorf("%d calls made, want %d; %+v", asked.calls(), tc.calls, stopped)
			}
			if !strings.Contains(err.Error(), tc.why) {
				t.Errorf("%q does not say %q", err, tc.why)
			}
		})
	}
}

// With calls in flight the limit on them holds to the call.
func TestRun_limitsInParallel(t *testing.T) {
	t.Parallel()
	cases := corpus(t)
	asked := &recorder{Asker: fakeAsker{cases: cases}}
	opt := options(asked)
	opt.Parallel, opt.Limits = 8, &Limits{Calls: 11}
	if _, err := Run(t.Context(), opt, cases); err == nil || asked.calls() > 11 {
		t.Errorf("%d calls, %v", asked.calls(), err)
	}
}

// A run with limits that its ctx ends is no report either.
func TestRun_limitsCancelled(t *testing.T) {
	t.Parallel()
	why := errors.New("time is up")
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(why)
	opt := options(fakeAsker{outcome: llm.OutcomeTimedOut})
	opt.Limits = &Limits{}
	_, err := Run(ctx, opt, []Case{toy()})
	var stopped *StoppedError
	if !errors.As(err, &stopped) || !errors.Is(err, why) || stopped.Calls != 0 {
		t.Errorf("Run() = %v", err)
	}
}

// endsAt is Asker until call at, which ends the run's ctx once it has its
// answer: outcome, or Asker's when that is OK.
type endsAt struct {
	scan.Asker
	at      int64
	outcome llm.Outcome
	end     func()
	calls   atomic.Int64
}

func (e *endsAt) Ask(ctx context.Context, system, user string, schema llm.Schema) (string, llm.CallCost, llm.Outcome, error) {
	content, cost, outcome, err := e.Asker.Ask(ctx, system, user, schema)
	if e.calls.Add(1) == e.at {
		e.end()
		if e.outcome != llm.OutcomeOK {
			return "", llm.CallCost{}, e.outcome, errors.New("no answer")
		}
	}
	return content, cost, outcome, err
}

// A ctx that ends cuts a run short only when something is still to be asked.
func TestRun_ctxEnds(t *testing.T) {
	t.Parallel()
	// One call at a time: a scan, its judge, the fix of its one critical finding,
	// the judge alone.
	distinct := toy()
	distinct.Expected[0].Headline, distinct.Expected[1].Headline = "crit", "minor"
	control := toy()
	control.Expected = nil // its scan is its only call
	for _, tc := range []struct {
		name    string
		of      Case
		samples int
		at      int64
		outcome llm.Outcome
		kept    bool
	}{
		{"after the last answer", distinct, 1, 4, llm.OutcomeOK, true},
		{"after a last call no redraw would change", distinct, 1, 4, llm.OutcomeTooLarge, true},
		{"before the last call's redraw", distinct, 1, 4, llm.OutcomeRateLimited, false},
		{"before the last call", distinct, 1, 3, llm.OutcomeOK, false},
		{"before a fix call", distinct, 1, 2, llm.OutcomeOK, false},
		{"before a fix call's redraw", distinct, 1, 3, llm.OutcomeTimedOut, false},
		{"before a scan's judge", toy(), 1, 1, llm.OutcomeOK, false},
		{"before the last scan", control, 2, 1, llm.OutcomeOK, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			why := errors.New("time is up")
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			asker := &endsAt{Asker: fakeAsker{cases: []Case{tc.of}}, at: tc.at, outcome: tc.outcome, end: func() { cancel(why) }}
			opt := options(asker)
			opt.Samples, opt.Parallel, opt.Limits = tc.samples, 1, &Limits{Calls: 100}
			r, err := Record(ctx, opt, []Case{tc.of}, SetInvented, "m", "high")
			if asker.calls.Load() != tc.at {
				t.Errorf("%d calls, want %d", asker.calls.Load(), tc.at)
			}
			if !tc.kept {
				var stopped *StoppedError
				if !errors.As(err, &stopped) || !errors.Is(err, why) || stopped.Calls != int(tc.at) {
					t.Errorf("Record() = %v", err)
				}
				return
			}
			if err != nil || !r.Complete() || r.Totals.Caught != r.Totals.Seeded {
				t.Fatalf("Record() = %+v, %v", r.Totals, err)
			}
			d := NewDir(t.TempDir())
			if _, err := d.Write(r, day(t, "2027-01-02")); err != nil {
				t.Fatal(err)
			}
			if local, unreadable, _ := recorded(t, d); len(local) != 1 || len(unreadable) != 0 {
				t.Errorf("stored %v, unreadable %v", local, unreadable)
			}
		})
	}
}

// inFlight says on asked that a call is made, and answers none before ctx ends.
type inFlight struct{ asked chan struct{} }

func (f inFlight) Ask(ctx context.Context, _, _ string, _ llm.Schema) (string, llm.CallCost, llm.Outcome, error) {
	f.asked <- struct{}{}
	<-ctx.Done()
	return "", llm.CallCost{}, llm.OutcomeTimedOut, ctx.Err()
}

func TestRun_ctxEndsInFlight(t *testing.T) {
	t.Parallel()
	why := errors.New("time is up")
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	control := toy()
	control.Expected = nil
	asker := inFlight{make(chan struct{}, 1)}
	opt := options(asker)
	opt.Limits = &Limits{}
	done := make(chan error, 1)
	go func() {
		_, err := Run(ctx, opt, []Case{control})
		done <- err
	}()
	waittest.Recv(t, "the only call", asker.asked)
	cancel(why)
	var stopped *StoppedError
	if err := waittest.Recv(t, "the run's end", done); !errors.As(err, &stopped) || !errors.Is(err, why) || stopped.Calls != 1 || stopped.Answers != 0 {
		t.Errorf("Run() = %v", err)
	}
}

func TestPublicErr(t *testing.T) {
	t.Parallel()
	const host = "gateway.corp.example"
	for _, tc := range []struct {
		err  error
		want string
	}{
		{&llmwire.APIError{StatusCode: 401, Code: host, Message: "key hash of " + host, Class: llmwire.ErrAuth}, "status 401, authentication failed"},
		{&llmwire.APIError{Message: host, Class: llmwire.ErrUpstream}, "upstream failure"},
		{fmt.Errorf("post https://%s: %w", host, context.DeadlineExceeded), "context deadline exceeded"},
		{fmt.Errorf("post: %w", &net.OpError{Op: "dial", Err: errors.New("lookup " + host)}), "connection failed"},
		{errors.New(host), "unknown failure"},
	} {
		var s CallStat
		s.end(llm.OutcomeError, tc.err)
		if s.Err != tc.want {
			t.Errorf("%v is recorded as %q, want %q", tc.err, s.Err, tc.want)
		}
	}
}
