package onboarding

import "fmt"

// UnknownTarget is a requested target the team does not hold. The HTTP layer
// answers 400 with Msg.
type UnknownTarget struct{ Msg string }

func (e *UnknownTarget) Error() string { return e.Msg }

// NoClaim is a remove naming a project the team holds no claim on, or one it
// holds through teams.yaml only, which this API cannot give up. The HTTP layer
// answers 400 with Msg.
type NoClaim struct{ Msg string }

func (e *NoClaim) Error() string { return e.Msg }

// ProjectTarget is a whole project named on a forge without project targets.
// Nothing was written. The HTTP layer answers 400.
type ProjectTarget struct{ Project string }

func (e *ProjectTarget) Error() string {
	return e.Project + ": on this forge every repository is named, OWNER/repo"
}

// ForeignHook is a same-named hook pointing at another maloney instance. It
// is never rewritten, never pruned, never deleted; only reported.
type ForeignHook struct{ Msg string }

func (e *ForeignHook) Error() string { return e.Msg }

// ClaimConflict is a target another team holds, in its teams.yaml block or
// by a claim on the same server. Nothing was written. The HTTP
// layer answers 409 naming the holder.
type ClaimConflict struct {
	Project string
	// Repo is "" for a whole project.
	Repo      string
	OtherTeam string
}

// Target is the conflicting target as `KEY` or `KEY/repo`.
func (c *ClaimConflict) Target() string {
	return Target{Project: c.Project, Repo: c.Repo}.Key()
}

func (c *ClaimConflict) Error() string {
	return fmt.Sprintf("%s is claimed by team %s", c.Target(), c.OtherTeam)
}

// UpstreamError is the forge failing the admin-rights proof for a reason that
// is not "you are not an admin": it aborts the whole request rather than one
// target. The HTTP layer answers 502.
//
// Status is the HTTP status the forge answered, or 0 for a transport failure.
type UpstreamError struct {
	Target string
	Status int
	Err    error
}

func (e *UpstreamError) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("the forge answered HTTP %d on %s", e.Status, e.Target)
	}
	return fmt.Sprintf("the forge is unreachable on %s: %v", e.Target, e.Err)
}

func (e *UpstreamError) Unwrap() error { return e.Err }
