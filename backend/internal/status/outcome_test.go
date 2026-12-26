package status

import (
	"strings"
	"testing"
	"time"

	"github.com/trick77/maloney/internal/config"
	"github.com/trick77/maloney/internal/store"
)

// A scan cut at the chunk limit is completed, but shown as such with the
// files it never reached; one that ran to the end of its order is not.
func TestCompletedScanLabels(t *testing.T) {
	now := time.Date(2026, 12, 14, 3, 0, 0, 0, time.UTC)
	cut := store.EndChunkLimit
	for _, tc := range []struct {
		reason    *string
		text, why string
	}{
		{nil, "completed", ""},
		{&cut, "chunk limit", "after 5 of 9 files"},
	} {
		s := store.ScanSummary{Status: store.ScanCompleted, EndReason: tc.reason, FilesScanned: 4, FilesSkipped: 1,
			FilesTotal: 9, CommitID: "abcdef1234567", UpdatedAt: now, FinishedAt: &now}
		got := repoRow(store.RepoStatus{Project: "P", Repo: "r", LastScan: s}, config.Forge{BaseURL: "https://bb"}, now).State
		if got.Text != tc.text {
			t.Errorf("reason %v: state %q, want %q", tc.reason, got.Text, tc.text)
		}
		if tc.why != "" && !strings.Contains(got.Title, tc.why) {
			t.Errorf("reason %v: title %q, want it to hold %q", tc.reason, got.Title, tc.why)
		}
	}
}

// Every outcome the runner writes has a label of its own: a raw constant on
// the page would mean one was added without its wording.
func TestOutcomeLabels(t *testing.T) {
	for name, want := range map[string]cell{
		store.DayBudgetSpent:   {Text: "budget spent", Class: "on"},
		store.DayRepoLimit:     {Text: "repo limit", Class: "on"},
		store.DayCostLimit:     {Text: "cost limit", Class: "on"},
		store.DayNothingToScan: {Text: "nothing to scan"},
		store.DayFailed:        {Text: "failed", Class: "bad"},
		store.DayModelFailed:   {Text: "model failed", Class: "bad"},
		store.DayForgeFailed:   {Text: "forge failed", Class: "bad"},
		store.DayInterrupted:   {Text: "interrupted", Class: "warn"},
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
