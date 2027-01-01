# AGENTS.md

Daily security scan of Bitbucket Data Center 10.x (on-prem) repos.
Go module in `backend/`, SQLite (`ncruces/go-sqlite3`, pure Go) under `/data`, plumbing from ship's kit.

## Commands

- Gate = `make check` (ship master; `SHIP_CMD=<binary>` locally). GitHub is never first to find a failure.
- Commit subjects + PR titles: Go style `area: what` (`config: …`, `store: …`), gated by ship; release notes list them by area.
- Fresh clone: `make hooks` before the first push (no Makefile: `go run github.com/trick77/ship@master hooks`; check, conform and init install it too); without the pre-push hook a push skips the gate.
- Evals (`backend/cmd/evals`) cost model calls, are no gate; every run is committed with its row in
  `backend/internal/evals/results/README.md`. `maloney evals` on an instance stores in its data dir; that JSON gets
  published by hand: no team, host, key, path, raw gateway or configuration error may enter it or the output, nor
  what was typed, the slug included. Its LLM key comes with the call, never a team's: a run is a deliberate act on the
  caller's budget. Two sets, scored apart: invented `backend/internal/evals/corpus/`, real (`-corpus real`)
  `corpus/real/` in it: upstream code under its own licences, never edit it; `cd backend && go run ./cmd/evalcase check`
  verifies it against GitHub.
- Release: `gh workflow run Release`, GitHub-hosted runners only.

## Rules

- Env vars `BACKEND_*` only, all in `config.go`; invalid values abort the boot naming the variable.
- `teams.yaml`: secrets as env var names, never values. Unknown key or bad value disables that team only, logged
  `team_disabled` with `team` and `reason`; file faults (unparseable, duplicate slug, two teams claiming one repo on
  one server) abort.
- Every team log line carries the `team` attr.
- Bitbucket-specific code only in `internal/bitbucket`, `config`, `app`; everything else speaks `internal/forge` and
  takes formats and wording from `config`.
- No secret in logs, the DB, `/readyz` or the status page.
- Fix proposal = own call + own prompt (`security_fix.txt`, `FixSystemMessage`), never a field of scan or judge: those
  prompts stay comparable across eval rows. Text only, in the comment and on the status page; never a commit on the
  report branch, never the `suggestion` fence: Bitbucket anchors suggestions on diff lines only, the report PR changes
  only the marker file (owner's decision).
- `hardcoded_secret`: no fix call, nor for a finding whose evidence may hold a secret. A model that read the
  secret writes no code that is shown.
- Login = `BACKEND_ADMIN_TOKEN` (required) + optional OIDC, token only while the provider is down. Stateless signed
  cookie (kit's `kit/auth`), no session table, so no revocation; the token derives its key: rotating it logs everyone
  out. Only the status tabs sit behind it; onboarding and webhook keep their own secrets.
- DB: read `docs/schema.md` first, regenerate per its header; `model.go` comments feed it too. Fields of
  table-bound types are not in it: nothing checks a field against a column. Never edit an applied migration.
- Tests: real SQLite file in `t.TempDir()`, never `:memory:`. Wait on events (`kit/waittest`), never sleeps.
- Probes are exec (`maloney -healthcheck`): kit answers loopback only.
- uid/gid `65532:65532`; bind mounts, never named volumes; no web framework, no ORM.
