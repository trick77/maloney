package status

import (
	"testing"

	"github.com/trick77/maloney/internal/store"
)

// Every outcome the runner writes has a label of its own: a raw constant on
// the page would mean one was added without its wording.
func TestOutcomeLabels(t *testing.T) {
	for name, want := range map[string]cell{
		store.DayBudgetSpent:     {Text: "budget spent", Class: "on"},
		store.DayRepoLimit:       {Text: "repo limit", Class: "on"},
		store.DayNothingToScan:   {Text: "nothing to scan"},
		store.DayFailed:          {Text: "failed", Class: "bad"},
		store.DayModelFailed:     {Text: "model failed", Class: "bad"},
		store.DayBitbucketFailed: {Text: "bitbucket failed", Class: "bad"},
		store.DayInterrupted:     {Text: "interrupted", Class: "warn"},
	} {
		got := outcome(store.DayStatus{Outcome: &name})
		if got.Text != want.Text || got.Class != want.Class {
			t.Errorf("%s: %q/%q, want %q/%q", name, got.Text, got.Class, want.Text, want.Class)
		}
		if got.Title == "" {
			t.Errorf("%s: no title", name)
		}
	}
}
