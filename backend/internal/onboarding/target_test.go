package onboarding

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/trick77/maloney/internal/config"
)

func TestTargetAccessors(t *testing.T) {
	cases := []struct {
		target                    Target
		isProject                 bool
		key, label, botPermission string
	}{
		{Target{Project: "PROJ"}, true, "PROJ", "PROJ (project)", "PROJECT_WRITE"},
		{Target{Project: "PROJ", Repo: "r"}, false, "PROJ/r", "PROJ/r", "REPO_WRITE"},
	}
	for _, c := range cases {
		if got := c.target.IsProject(); got != c.isProject {
			t.Errorf("%v IsProject = %t, want %t", c.target, got, c.isProject)
		}
		if got := c.target.Key(); got != c.key {
			t.Errorf("%v Key = %q, want %q", c.target, got, c.key)
		}
		if got := c.target.Label(); got != c.label {
			t.Errorf("%v Label = %q, want %q", c.target, got, c.label)
		}
		if got := c.target.BotPermission(); got != c.botPermission {
			t.Errorf("%v BotPermission = %q, want %q", c.target, got, c.botPermission)
		}
	}
}

// nil is every held target; a subset filters and keeps its own order.
func TestTargetsForSubsetFiltersAndKeepsOrder(t *testing.T) {
	tm := newTeam(whole("A"), repos("B", "x", "y"))
	for _, c := range []struct {
		subset []string
		want   []Target
	}{
		{nil, []Target{{Project: "A"}, {Project: "B", Repo: "x"}, {Project: "B", Repo: "y"}}},
		{[]string{"B/y", "A"}, []Target{{Project: "B", Repo: "y"}, {Project: "A"}}},
	} {
		got, err := TargetsFor(tm, c.subset)
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("TargetsFor(%v) = %v, %v, want %v", c.subset, got, err, c.want)
		}
	}
	// An empty non-nil subset narrows to nothing; nil means all.
	if got, _ := TargetsFor(tm, []string{}); len(got) != 0 {
		t.Errorf("empty subset = %v, want none", got)
	}
}

// The message is pinned byte for byte, duplicates in the unknown list
// included, with `known:` in claim order.
func TestTargetsForUnknownMessage(t *testing.T) {
	_, err := TargetsFor(newTeam(whole("A"), repos("B", "x")), []string{"A", "B/y", "Z", "B/y"})
	var ut *UnknownTarget
	if !errors.As(err, &ut) {
		t.Fatalf("err = %v, want *UnknownTarget", err)
	}
	want := "not held by team platform: B/y, Z, B/y; known: A, B/x"
	if ut.Error() != want {
		t.Errorf("message =\n%q\nwant\n%q", ut.Error(), want)
	}
}

func TestUnion(t *testing.T) {
	got := Union(
		[]config.ProjectScope{repos("A", "x"), whole("B")},
		[]config.ProjectScope{repos("A", "y", "x"), repos("B", "z"), repos("C", "c")},
		[]config.ProjectScope{whole("C")},
	)
	want := []config.ProjectScope{repos("A", "x", "y"), whole("B"), whole("C")}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Union = %+v, want %+v", got, want)
	}
	// The inputs are not aliased: appending to the result leaves them alone.
	in := []config.ProjectScope{repos("A", "x")}
	out := Union(in, []config.ProjectScope{repos("A", "y")})
	if len(in[0].Repos) != 1 || len(out[0].Repos) != 2 {
		t.Errorf("in = %v out = %v", in, out)
	}
	if Union() != nil {
		t.Error("Union of nothing is not nil")
	}
	// Keys differing only in case are one project, in the first spelling.
	got = Union([]config.ProjectScope{repos("PLAT", "x")}, []config.ProjectScope{whole("plat")})
	if !reflect.DeepEqual(got, []config.ProjectScope{whole("PLAT")}) {
		t.Errorf("case-folded Union = %+v", got)
	}
}

// Ownership ignores the key's case, as Bitbucket does.
func TestOwnershipFoldsCase(t *testing.T) {
	tm := newTeam(whole("PLAT"), repos("INFRA", "tf"))
	if !owns(tm, "plat", "x") || !owns(tm, "infra", "tf") || owns(tm, "infra", "other") {
		t.Error("owns does not fold the key's case")
	}
	if claimKind(tm, "plat") != "whole" || claimKind(tm, "Infra") != "repos" || claimKind(tm, "x") != "none" {
		t.Error("claimKind does not fold the key's case")
	}
}

// Repo slugs fold like keys: teams.yaml's `Ledger` is Bitbucket's `ledger`.
func TestRepoSlugFoldsCase(t *testing.T) {
	tm := newTeam(repos("PAY", "Ledger"))
	if !owns(tm, "PAY", "ledger") || !owns(tm, "pay", "LEDGER") {
		t.Error("owns does not fold the slug's case")
	}
	got, err := TargetsFor(tm, []string{"pay/ledger"})
	if err != nil || !slices.Equal(got, []Target{{Project: "PAY", Repo: "Ledger"}}) {
		t.Errorf("TargetsFor = %v, %v", got, err)
	}
	u := Union([]config.ProjectScope{repos("PAY", "Ledger")}, []config.ProjectScope{repos("pay", "ledger", "web")})
	if !reflect.DeepEqual(u, []config.ProjectScope{repos("PAY", "Ledger", "web")}) {
		t.Errorf("Union = %+v, want one Ledger", u)
	}
	other := &config.Team{Slug: "pay", Projects: []config.ProjectScope{repos("PAY", "Ledger")}}
	if c := yamlHolder([]*config.Team{other}, "", repos("pay", "ledger")); c == nil || c.OtherTeam != "pay" {
		t.Errorf("yamlHolder = %+v, want the payments team", c)
	}
}

func TestRefusalReasons(t *testing.T) {
	cases := []struct {
		name string
		got  string
		want string
	}{
		{"project under a repos claim", notOwnedReason(Target{Project: "P"}, Claim{Kind: "repos"}),
			"this team holds specific repos of P; onboard those, or claim the whole project"},
		{"repo under a repos claim", notOwnedReason(Target{Project: "P", Repo: "r"}, Claim{Kind: "repos"}),
			"not held by this team; claim it first (projects in the body)"},
		{"unclaimed project", notOwnedReason(Target{Project: "P"}, Claim{Kind: "none"}),
			"not held by this team; claim it first (projects in the body)"},
		{"whole claim", wholeClaimReason(Target{Project: "P", Repo: "r"}),
			"this team holds all of P: one project webhook covers it, a repo webhook next to it would deliver every event twice"},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s =\n%q\nwant\n%q", c.name, c.got, c.want)
		}
	}
}

func TestUpstreamErrorMessage(t *testing.T) {
	inner := transportErr("dial tcp: no route to host")
	cases := []struct {
		err  *UpstreamError
		want string
	}{
		{&UpstreamError{Target: "PROJ", Status: 500, Err: statusErr(500, "boom")},
			"the forge answered HTTP 500 on PROJ"},
		{&UpstreamError{Target: "PROJ", Status: 0, Err: inner},
			"the forge is unreachable on PROJ: dial tcp: no route to host"},
	}
	for _, c := range cases {
		if got := c.err.Error(); got != c.want {
			t.Errorf("Error() = %q, want %q", got, c.want)
		}
	}
	wrapped := &UpstreamError{Target: "P", Err: inner}
	if !errors.Is(wrapped, inner) {
		t.Error("UpstreamError does not unwrap to its cause")
	}
}
