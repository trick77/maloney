package store

import "time"

// Scan states, finding states, PR states and call kinds, as the CHECK
// constraints in migrations/0001_init.sql spell them.
const (
	ScanRunning   = "running"
	ScanCompleted = "completed"
	ScanAbandoned = "abandoned"

	FindingDroppedValidation = "dropped_validation"
	FindingRepeat            = "repeat"
	FindingUnjudged          = "unjudged"
	FindingJudgedDropped     = "judged_dropped"
	FindingNotCritical       = "not_critical"
	FindingCritical          = "critical"
	FindingMuted             = "muted"

	PROpening  = "opening"
	PROpen     = "open"
	PRDeclined = "declined"
	PRMerged   = "merged"
	PRDeleted  = "deleted"

	CallProfile = "profile"
	CallScan    = "scan"
	CallJudge   = "judge"
)

// Day is one team's scan day; the row is the daily limit.
//
// Table: days
type Day struct {
	TeamSlug   string
	Day        string
	ClaimedAt  time.Time
	FinishedAt *time.Time
	CallsUsed  int
	Outcome    *string
	ScanID     *int64
}

// Scan is one scan of a repo at one commit, worked through in chunks;
// NextPath/NextLine is where the next chunk starts.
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
	// Profile is the repository profile (JSON) the scan's first model call
	// produced; nil until then.
	Profile        *string
	NextPath       string
	NextLine       int
	FilesTotal     int
	FilesScanned   int
	FilesSkipped   int
	FailedAttempts int
	StartedAt      time.Time
	UpdatedAt      time.Time
	FinishedAt     *time.Time
}

// Call is one model call (profile, scan or judge), the only ledger of the
// scan's cost. Cost nil is unpriced, never zero.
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

// Finding is one finding a scan chunk returned, whatever became of it.
//
// Table: findings
type Finding struct {
	ID          int64
	ScanID      int64
	TeamSlug    string
	Project     string
	Repo        string
	Day         string
	File        string
	Line        int
	EndLine     int
	Category    string
	Headline    string
	Explanation string
	Attack      string
	Evidence    []string
	Fingerprint string
	HasSecret   bool
	Status      string
	DropReason  *string
	JudgeReason *string
	Proof       []string
	RepeatOf    *int64
	ScanPRID    *int64
	CommentID   *int64
	ReportedAt  *time.Time
	CreatedAt   time.Time
}

// PR is the PR a scan reports its critical findings in. PRID is nil while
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

// Mute is a finding marked a false positive in its report PR. It matches a
// later finding in the same repo and file sharing at least one evidence line
// hash.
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
	CreatedAt      time.Time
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
