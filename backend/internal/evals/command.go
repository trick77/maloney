package evals

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/trick77/ship/kit/version"
)

// What cmd/evals and `maloney evals` share around Run.

// SelectCases is the corpus, or the cases of it only names, comma-separated.
func SelectCases(only string) ([]Case, error) {
	cases, err := LoadCorpus()
	if err != nil || only == "" {
		return cases, err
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

// Record is Run with what it ran on in the report: the model and the effort
// opt.Asker was built with ("" is the model's balanced level), this binary's
// version and the fingerprints of its corpus and prompts.
func Record(ctx context.Context, opt Options, cases []Case, model, effort string) (Report, error) {
	corpus, err := CorpusVersion()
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
	return r, nil
}

// JSON is the result file's content.
func (r Report) JSON() ([]byte, error) {
	blob, err := json.MarshalIndent(r, "", " ")
	return append(blob, '\n'), err
}

// Answered reports whether any scan gave a usable answer: without one, a wrong
// key or no gateway, the report has no figure.
func (r Report) Answered() bool {
	for _, c := range r.Cases {
		for _, ch := range c.Chunks {
			if slices.ContainsFunc(ch.Samples, Sample.answered) {
				return true
			}
		}
	}
	return false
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
