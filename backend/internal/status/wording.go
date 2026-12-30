package status

import "github.com/trick77/maloney/internal/config"

// wording is what the pages say differently with teams and without
// (Deps.Single): the sentences that would name one. The rest of them is the
// same for both.
type wording struct {
	// offListOne and offListMany follow the number of repositories the critical
	// findings left out are in.
	offListOne, offListMany string
	// noLonger is why a repository's scan was given up, notListed what a
	// repository off the list has in place of its next scan, noteNotListed the
	// same on a finding.
	noLonger, notListed, noteNotListed string
	// unlisted follows the repositories' hint before a run listed them.
	unlisted string
	// daily opens the sentence on the limits, limits their list at a page's
	// foot; off stands in for the sentence while scanning is off.
	daily, limits, off string
	// counts says where the finding texts are.
	counts string
	// notes is what a repository's .maloney/context.md is called.
	notes string
}

var (
	withTeams = wording{
		offListOne:    "repository that is not in its team's latest list",
		offListMany:   "repositories that are not in their team's latest list",
		noLonger:      "Repository gone, archived or no longer the team's",
		notListed:     "not in the team's latest repository list",
		noteNotListed: "Repository not in the team's latest list",
		unlisted:      " A run lists the team's repositories first, so ones never scanned may be missing here.",
		daily:         "Maloney scans once a day for this team and stops at the first limit it reaches: ",
		limits:        "Per team and day: ",
		off:           "Scanning is off for this team, so no new run starts.",
		counts:        "Counts only: finding texts are on a team's Findings page.",
		notes:         "Team notes",
	}
	withoutTeams = wording{
		offListOne:    "repository that is not in the latest list",
		offListMany:   "repositories that are not in the latest list",
		noLonger:      "Repository gone, archived or no longer listed",
		notListed:     "not in the latest repository list",
		noteNotListed: "Repository not in the latest list",
		unlisted:      " A run lists the repositories first, so ones never scanned may be missing here.",
		daily:         "Maloney scans once a day and stops at the first limit it reaches: ",
		limits:        "Per day: ",
		off:           "Scanning is off, so no new run starts.",
		counts:        "Counts only: finding texts are on the Findings page.",
		notes:         "Repository notes",
	}
)

// reporting is what the pages say differently of a team whose findings go into
// report PRs and of a scan-only one (config.Team.ScanOnly).
type reporting struct {
	// notCritical explains the number of open findings that are not critical.
	notCritical string
	// few is why a figure over the critical findings is withheld.
	few string
}

var (
	inPRs    = reporting{notCritical: "open now, whatever their age; not reported", few: fewReported}
	pageOnly = reporting{notCritical: "open now, whatever their age", few: fewCritical}
)

func reportingOf(t *config.Team) reporting {
	if t.ScanOnly {
		return pageOnly
	}
	return inPRs
}

func (d Deps) wording() wording {
	if d.Single != nil {
		return withoutTeams
	}
	return withTeams
}
