package store

import "time"

// Scan states, finding states, PR states, call kinds and fetch outcomes, as
// the CHECK constraints in migrations/ spell them.
const (
	ScanRunning   = "running"
	ScanCompleted = "completed"
	ScanAbandoned = "abandoned"
	ScanTooLarge  = "too_large"

	FindingDroppedValidation = "dropped_validation"
	FindingRepeat            = "repeat"
	FindingUnjudged          = "unjudged"
	FindingJudgedDropped     = "judged_dropped"
	FindingNotCritical       = "not_critical"
	FindingCritical          = "critical"
	FindingMuted             = "muted"

	// ResolvedGone: at the start of a scan its file was gone or held none of
	// its lines. ResolvedJudgeCleared: a completed scan read its file, changed
	// since it was last seen, did not find it, and the judge, shown the code as
	// it is now, dropped it (CommitRecheck). ResolvedNotFoundAgain: the same
	// without asking the judge, written by releases before the recheck only.
	ResolvedGone          = "gone"
	ResolvedNotFoundAgain = "not_found_again"
	ResolvedJudgeCleared  = "judge_cleared"

	PROpening  = "opening"
	PROpen     = "open"
	PRDeclined = "declined"
	PRMerged   = "merged"
	PRDeleted  = "deleted"

	CallProfile = "profile"
	CallScan    = "scan"
	CallJudge   = "judge"
	CallFix     = "fix"

	// FixProposed: a replacement of lines. FixHintOnly: words only. FixNone:
	// the model proposed nothing. FixFailed: the call gave no usable answer.
	// FixSkipped: no call was made.
	FixProposed = "proposed"
	FixHintOnly = "hint_only"
	FixNone     = "none"
	FixFailed   = "failed"
	FixSkipped  = "skipped"

	FetchOK       = "ok"
	FetchTooLarge = "too_large"
	FetchFailed   = "failed"

	// MuteFalsePositive: the finding is none. MuteAcceptedRisk: it is real, and
	// the team lives with it; such a mute always has a reason.
	MuteFalsePositive = "false_positive"
	MuteAcceptedRisk  = "accepted_risk"
)

// The fix reasons the store names; findings.fix_reason has no CHECK, the
// others are validation reasons and call outcomes.
const (
	// FixReasonLimit: the scan made its MaxFixCalls.
	FixReasonLimit = "fix_limit"
	// FixReasonDayCost: the day's spend limit was reached.
	FixReasonDayCost = "day_cost_limit"
	// FixReasonModelUnavailable: a fix call before it in the scan failed for a
	// reason that is not its finding's.
	FixReasonModelUnavailable = "model_unavailable"
	// FixReasonCommentRejected: the forge refused the comment that carried
	// the proposal (MarkFixRejected).
	FixReasonCommentRejected = "comment_rejected"
)

// MaxFixCalls is the most fix calls one scan makes (FixCalls).
const MaxFixCalls = 20

// Day is one team's scan day; the row is the daily limit. The calls taken
// against it are counted in calls (BudgetCallsUsed), not kept here.
//
// Table: days
type Day struct {
	TeamSlug   string
	Day        string
	ClaimedAt  time.Time
	FinishedAt *time.Time
	Outcome    *string
	ScanID     *int64
}

// Scan is one scan of a repo at one commit, worked through in chunks;
// NextIndex/NextLine is where the next chunk starts: the index of the file in
// the scan order (server code before client code, entry points first, with the
// files they import, recomputed from the tree at CommitID), then the line
// inside it. OrderHash is the hash of the order the cursor counts in; a scan whose recomputed order hashes
// differently (a release changed the ordering rules) restarts from index 0.
// A repo over the clone size limit gets a row closed at once with status
// too_large.
//
// Table: scans
type Scan struct {
	ID        int64
	TeamSlug  string
	Project   string
	Repo      string
	Branch    string
	CommitID  string
	Status    string
	EndReason *string
	// RepoProfile is the repository profile (JSON) the scan's first model
	// call produced; nil until then.
	RepoProfile *string
	// TeamNotes: the repo had team notes (scan.NotesPath) at CommitID.
	TeamNotes bool
	NextIndex int
	NextLine  int
	OrderHash string
	// FilesTotal are the files the scan is to read, FilesUnchanged those it
	// left out: read before, and unchanged since.
	FilesTotal     int
	FilesUnchanged int
	// FilesClientUnread are the client files without a risky pattern
	// (files.File.Quiet), which no scan reads: in neither of the two.
	FilesClientUnread int
	// QuietFiles (JSON) are such files the scan may read all the same, a
	// finding in them not settled when it started. Kept with the scan: its
	// list must not change under the cursor when one is settled meanwhile.
	QuietFiles     []string
	FilesScanned   int
	FilesSkipped   int
	FailedAttempts int
	// ChunksScanned is the chunks the model answered since the cursor last
	// started at index 0, held against config.Scan.MaxChunksPerRepo.
	ChunksScanned int
	StartedAt     time.Time
	UpdatedAt     time.Time
	FinishedAt    *time.Time
	// ReportedAt is set once the completed scan's report left no critical
	// finding of the repo never posted, whichever scan found it; nil on the
	// repo's newest completed scan means the report is retried.
	ReportedAt *time.Time
}

// ScannedFile is a file of a repo a scan has read whole: FileOID is its git
// blob id at that scan's commit. A file without a row is still to read: new,
// changed or due again, or skipped by the scans.
//
// Table: scanned_files
type ScannedFile struct {
	TeamSlug  string
	Project   string
	Repo      string
	Path      string
	FileOID   string
	ScanID    int64
	ScannedAt time.Time
}

// Call is one model call (profile, scan, judge or fix), the only ledger of the
// scan's cost. Cost nil is unpriced, never zero. Round is the judge round
// within a chunk (1..3) for kind judge, 0 otherwise. Kind fix is the patch
// proposal for one critical finding. Profile is the llmwire profile id the
// call ran on, not the repository profile.
//
// Table: calls
type Call struct {
	ID                    int64
	TeamSlug              string
	Project               string
	Repo                  string
	ScanID                *int64
	Day                   string
	Kind                  string
	Outcome               string
	Round                 int
	Profile               *string
	Model                 *string
	Deployment            *string
	ReasoningSent         *string
	FinishReason          *string
	CallID                *string
	LiteLLMVersion        *string
	InputTokens           *int64
	InputUncachedTokens   *int64
	CacheReadTokens       *int64
	CacheWriteTokens      *int64
	OutputTokens          *int64
	ReasoningTokens       *int64
	CostNanoUSD           *int64
	CostInputNanoUSD      *int64
	CostCacheReadNanoUSD  *int64
	CostCacheWriteNanoUSD *int64
	CostOutputNanoUSD     *int64
	CostReasoningNanoUSD  *int64
	CostToolUsageNanoUSD  *int64
	KeySpendNanoUSD       *int64
	HeadersMS             *int64
	TotalMS               *int64
	Warnings              []string
	CreatedAt             time.Time
}

// Finding is one finding a scan chunk returned, whatever became of it. Its
// identity is overlap: same team, project, repo and file, and at least one
// shared evidence line hash; Fingerprint is kept as data only.
//
// Table: findings
type Finding struct {
	ID             int64
	ScanID         int64
	TeamSlug       string
	Project        string
	Repo           string
	Day            string
	File           string
	Line           int
	EndLine        int
	Category       string
	Headline       string
	Explanation    string
	Attack         string
	Evidence       []string
	EvidenceHashes []string
	// Related are the names the scan gave of other files or symbols needed
	// to follow the flaw, for the judge to resolve: model text, never a path
	// to open.
	Related     []string
	Fingerprint string
	HasSecret   bool
	Status      string
	DropReason  *string
	JudgeReason *string
	Proof       []string
	RepeatOf    *int64
	// ScanPRID is the prs row (PR.ID) it was reported in, not the forge's PR
	// id; CommentID the forge's comment holding it.
	ScanPRID   *int64
	CommentID  *int64
	ReportedAt *time.Time
	// CommentFailures counts the times the forge refused its comment as a bad
	// request (FailComment); at MaxCommentFailures it is given up.
	CommentFailures int
	// FileOID is the git blob id of File at the scan's commit; nil on a row
	// dropped in validation or stored before the column: unknown, which never
	// counts as a changed file, the only kind rechecked (CommitRecheck).
	FileOID *string
	// ResolvedAt is when a scan found a judged finding fixed, ResolvedScanID
	// that scan, ResolvedReason how (ResolvedGone, ResolvedJudgeCleared, on old
	// rows ResolvedNotFoundAgain); nil while it is open, and again once it is
	// found again. Never set on a repeat: the row it repeats carries it.
	ResolvedAt     *time.Time
	ResolvedScanID *int64
	ResolvedReason *string
	// FixStatus is what became of the patch proposal for a critical finding
	// (FixProposed, …), nil when none was asked for. FixReason is why there is
	// less than a proposal, or FixReasonCommentRejected.
	FixStatus *string
	FixReason *string
	// FixLine to FixEndLine are the lines of File that FixReplacement
	// replaces: 0 and "" unless FixProposed. FixHint says in words what to do,
	// "" unless FixProposed or FixHintOnly. Both are model text: escape them.
	FixLine        int
	FixEndLine     int
	FixReplacement string
	FixHint        string
	CreatedAt      time.Time
}

// FindingFix is what a fix call came to for one finding (CommitFix), the
// Fix fields of Finding: "" and 0 are none.
//
// Table: -
type FindingFix struct {
	Status      string
	Reason      string
	Line        int
	EndLine     int
	Replacement string
	Hint        string
}

// PR is the PR the repo's critical findings are reported in. PRID is nil while
// opening.
//
// Table: prs
type PR struct {
	ID        int64
	TeamSlug  string
	Project   string
	Repo      string
	Branch    string
	CommitID  string
	PRID      *int
	State     string
	CreatedAt time.Time
	ClosedAt  *time.Time
}

// Mute is a finding marked a false positive or an accepted risk (Kind) in its
// report PR. It matches a later finding in the same repo and file sharing at
// least one evidence line hash. PRID is the forge's PR id, CommentID the reply
// that muted it.
//
// Table: mutes
type Mute struct {
	ID             int64
	TeamSlug       string
	Project        string
	Repo           string
	File           string
	EvidenceHashes []string
	FindingID      int64
	PRID           int
	CommentID      int64
	MutedBy        string
	// Reason is what the muting reply gave as one, free text of a reviewer:
	// escape it wherever it is shown, never log it. nil when it gave none,
	// which only a MuteFalsePositive may.
	Reason    *string
	Kind      string
	CreatedAt time.Time
}

// Notice is the one answer the bot gives in a comment thread of a report PR.
//
// Table: notices
type Notice struct {
	TeamSlug      string
	Project       string
	Repo          string
	PRID          int
	RootCommentID int64
	CreatedAt     time.Time
}

// Claim is a project (Repo "") or a repo a team claimed through POST
// /onboard on top of its teams.yaml projects. Server is the team's forge
// base URL when it claimed: a project key is unique per server only.
//
// Table: claims
type Claim struct {
	ID        int64
	TeamSlug  string
	Server    string
	Project   string
	Repo      string
	ClaimedBy string
	ClaimedAt time.Time
}

// PREvent is one change of a report PR's state. PRRowID is the prs row
// (PR.ID), not the forge's PR id.
//
// Table: pr_events
type PREvent struct {
	ID        int64
	PRRowID   int64
	TeamSlug  string
	Project   string
	Repo      string
	State     string
	CreatedAt time.Time
}

// Fetch is one clone fetch of a repo. ScanID is nil when it led to no scan
// row, SizeBytes (the clone's size after it) when that was not measured.
//
// Table: fetches
type Fetch struct {
	ID        int64
	TeamSlug  string
	Project   string
	Repo      string
	ScanID    *int64
	Outcome   string
	Duration  time.Duration
	SizeBytes *int64
	CreatedAt time.Time
}

// ForgeError is one failed forge API request. ScanID is nil for a request
// outside a scan; Status is the HTTP status, 0 a transport error.
//
// Table: forge_errors
type ForgeError struct {
	ID        int64
	TeamSlug  string
	ScanID    *int64
	Method    string
	Status    int
	CreatedAt time.Time
}

// KnownFile is a file some scan read.
//
// Table: -
type KnownFile struct {
	ScannedFile
	// Unsettled: what that scan found in it was not seen through, so the file
	// has to be read again though it did not change. Either a finding of the
	// scan was never judged, and no later scan judges it; or the scan ended
	// before it completed and the file has an open finding, which only a
	// completing scan's recheck settles (CommitRecheck). A running scan counts
	// as one that did not complete, for the scan about to replace it
	// (ReplaceScan); the running scan itself has no use for it.
	Unsettled bool
}

// DaySpend is what the team's model calls of a scan day cost (DaySpent):
// NanoUSD sums the priced ones; Calls counts them all, Priced those with a
// cost, Unpriced those answered without one.
//
// Table: -
type DaySpend struct {
	NanoUSD                 int64
	Calls, Priced, Unpriced int
}

// FileCoverage is how much of a repo the team's scans have read.
//
// Table: -
type FileCoverage struct {
	Project string
	Repo    string
	// Read are the files the repo's newest scan read, Unchanged those it left
	// out as read before.
	Read      int
	Unchanged int
	// Left are the repo's files without a row in scanned_files, of Total: new
	// or changed ones no scan has got to, or skipped. Nil when the newest scan
	// read files before the table existed, so what it read is not known.
	Left  *int
	Total int
	// ClientUnread are the client files no scan reads, not among Total.
	ClientUnread int
}
