package evals

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"

	"github.com/trick77/ship/kit/version"
)

// What cmd/evals and `maloney evals` share around Run.

// SelectCases is the set, or the cases of it only names, comma-separated.
func SelectCases(set Set, only string) ([]Case, error) {
	cases, err := LoadSet(set)
	if err != nil {
		return nil, err
	}
	return pick(cases, only)
}

func pick(cases []Case, only string) ([]Case, error) {
	if len(cases) == 0 {
		return nil, errors.New("the set has no cases")
	}
	if only == "" {
		return cases, nil
	}
	var out []Case
	names := strings.Split(only, ",")
	for n, name := range names {
		i := slices.IndexFunc(cases, func(c Case) bool { return c.Name == strings.TrimSpace(name) })
		if i < 0 {
			// By its place: what was typed may name anything.
			return nil, fmt.Errorf("-cases: name %d of %d is no case of the corpus", n+1, len(names))
		}
		out = append(out, cases[i])
	}
	return out, nil
}

// Record is Run with what it ran on in the report: the set cases are of, the
// model and the effort opt.Asker was built with ("" is the model's balanced
// level), this binary's version and the fingerprints of the set and the prompts.
func Record(ctx context.Context, opt Options, cases []Case, set Set, model, effort string) (Report, error) {
	corpus, err := SetVersion(set)
	if err != nil {
		return Report{}, err
	}
	prompts, err := PromptsVersion()
	if err != nil {
		return Report{}, err
	}
	r, err := Run(ctx, opt, cases)
	if err != nil {
		return Report{}, err
	}
	r.Model, r.Effort, r.Version, r.Corpus, r.Prompts = model, effort, version.String(), corpus, prompts
	if effort == "" {
		r.Effort = "balanced"
	}
	if set != SetInvented {
		r.Set = string(set)
	}
	return r, nil
}

// CaseSet is the set the run's cases are of.
func (r Report) CaseSet() Set {
	if r.Set == "" {
		return SetInvented
	}
	return Set(r.Set)
}

// JSON is the result file's content.
func (r Report) JSON() ([]byte, error) {
	blob, err := json.MarshalIndent(r, "", " ")
	return append(blob, '\n'), err
}

// MinAnsweredShare is the share of its scans that must have answered for a run
// to count as complete: rates are over the answers alone, so a run of three
// answers would read as a perfect one. The bound is chosen, not measured. It is
// not 1, as one unparseable answer among 150 must not cost a run of ten minutes.
const MinAnsweredShare = 0.9

// MinAnswered is how many of a run's scans that is.
func MinAnswered(of int) int { return int(math.Ceil(MinAnsweredShare * float64(of))) }

// Scans is how many of the scans the run asked for answered; 0 of 0 when a
// scan has no outcome on record, which tells neither.
func (r Report) Scans() (answered, of int) {
	for _, c := range r.Cases {
		for _, ch := range c.Chunks {
			of += max(r.Samples, len(ch.Samples))
			for _, s := range ch.Samples {
				if s.Scan.Outcome == "" {
					return 0, 0
				}
				if s.answered() {
					answered++
				}
			}
		}
	}
	return answered, of
}

// Complete reports whether enough of the run's scans answered, true when its
// file does not tell.
func (r Report) Complete() bool {
	answered, of := r.Scans()
	return answered >= MinAnswered(of)
}

// Unanswered is "148 of 150 scans answered", "" when all did or the file does
// not tell: what has to stand beside the run's rates.
func (r Report) Unanswered() string {
	answered, of := r.Scans()
	if answered == of {
		return ""
	}
	return fmt.Sprintf("%d of %d scans answered", answered, of)
}

// Exit names on stderr what went wrong and is the command's exit code: 1 when
// production would have got a case wrong, 2 when a call never answered.
func (r Report) Exit(stderr io.Writer) int {
	wrong, incomplete := r.ErrWrong(), r.ErrIncomplete()
	if err := errors.Join(wrong, incomplete); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
	}
	switch {
	case wrong != nil:
		return 1
	case incomplete != nil:
		return 2
	}
	return 0
}
