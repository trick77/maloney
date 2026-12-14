package onboarding

import "testing"

// The tables are golden: compared byte for byte, so any drift in the
// fixed-width layout fails here.
func TestRenderStatusGolden(t *testing.T) {
	rows := []StatusRow{
		{Target{Project: "PROJ"}, true, true, "ok", []string{"PROJ/x"}, nil},
		{Target{Project: "PROJ", Repo: "my-repo"}, true, false, "missing", nil, nil},
		{Target{Project: "OTHER"}, false, false,
			"not held by this team; claim it first (projects in the body)", nil, nil},
		{Target{Project: "LONGPROJECTKEY"}, true, true,
			"stale: url: None -> 'https://m.test/webhooks/bitbucket/p'; active: False -> True",
			[]string{"A/b", "A/c"}, []string{"A/d -> https://old.test/webhooks/bitbucket/p"}},
	}
	if got, want := RenderStatus(rows), golden(t, "status.golden"); got != want {
		t.Errorf("RenderStatus =\n%s\n---want---\n%s", got, want)
	}
}

func TestRenderResultsGolden(t *testing.T) {
	results := []TargetResult{
		{Target{Project: "PROJ"}, "ok", "webhook created (id=42), maloney-bot granted PROJECT_WRITE", nil},
		{Target{Project: "PROJ", Repo: "my-repo"}, "failed", "upsert webhook HTTP 401: nope", nil},
		{Target{Project: "LONGPROJECTKEY", Repo: "r"}, "skipped", "no 'maloney' webhook found", nil},
	}
	if got, want := RenderResults(results), golden(t, "results.golden"); got != want {
		t.Errorf("RenderResults =\n%s\n---want---\n%s", got, want)
	}
}

// An empty table keeps a ten-wide target column.
func TestRenderEmpty(t *testing.T) {
	if got := RenderResults(nil); got != "target      status   detail\n---------------------------" {
		t.Errorf("RenderResults(nil) = %q", got)
	}
}

func TestStatusHealthy(t *testing.T) {
	ok := StatusRow{Target{Project: "P"}, true, true, "ok", nil, nil}
	cases := []struct {
		name string
		rows []StatusRow
		want bool
	}{
		{"all ok", []StatusRow{ok}, true},
		// A foreign hook belongs to another instance and does not make this
		// one unhealthy.
		{"foreign is not counted", []StatusRow{{Target{Project: "P"}, true, true, "ok", nil, []string{"P/r -> https://old"}}}, true},
		{"not owned", []StatusRow{{Target{Project: "P"}, false, true, "ok", nil, nil}}, false},
		{"bot cannot write", []StatusRow{{Target{Project: "P"}, true, false, "ok", nil, nil}}, false},
		{"stale hook", []StatusRow{{Target{Project: "P"}, true, true, "stale: x", nil, nil}}, false},
		{"stray hooks", []StatusRow{{Target{Project: "P"}, true, true, "ok", []string{"P/r"}, nil}}, false},
		{"one bad row spoils it", []StatusRow{ok, {Target{Project: "Q"}, true, true, "missing", nil, nil}}, false},
	}
	for _, c := range cases {
		if got := StatusHealthy(c.rows); got != c.want {
			t.Errorf("%s: StatusHealthy = %t, want %t", c.name, got, c.want)
		}
	}
}

func TestResultsHealthy(t *testing.T) {
	cases := []struct {
		name string
		rows []TargetResult
		want bool
	}{
		{"ok and skipped", []TargetResult{{Status: "ok"}, {Status: "skipped"}}, true},
		{"one failure", []TargetResult{{Status: "ok"}, {Status: "failed"}}, false},
	}
	for _, c := range cases {
		if got := ResultsHealthy(c.rows); got != c.want {
			t.Errorf("%s: ResultsHealthy = %t, want %t", c.name, got, c.want)
		}
	}
}
