# AGENTS.md

Daily security scan of Bitbucket Data Center 10.x (on-prem) and github.com repos.
Go module in `backend/`, SQLite (`ncruces/go-sqlite3`, pure Go) under `/data`, plumbing from ship's kit.

## Commands

- Gate = `make check` (ship master; `SHIP_CMD=<binary>` locally). GitHub is never first to find a failure.
- Commit subjects + PR titles: Go style `area: what` (`config: …`, `store: …`), gated by ship; release notes list them by area.
- Fresh clone: `make hooks` before the first push (no Makefile: `go run github.com/trick77/ship@master hooks`; check, conform and init install it too); without the pre-push hook a push skips the gate.
- Evals (`backend/cmd/evals`) cost model calls, are no gate; every run is committed with its row in
  `backend/internal/evals/results/README.md`. `maloney evals` on an instance stores in its data dir; that JSON gets
  published by hand: no team, host, key, path, raw gateway or configuration error may enter it or the output, nor
  what was typed, the slug included. Its LLM key comes with the call, never a team's: a run is a deliberate act on the
  caller's budget.
- Release: `gh workflow run Release`, GitHub-hosted runners only.

## Rules

- Env vars `BACKEND_*` only, all in `config.go`; invalid values abort the boot naming the variable.
- Two modes, strictly apart (`BACKEND_MODE`): `bitbucket` = teams, `github` = repo list, no team support, owner's
  decision. A `github:` block in `teams.yaml` disables its team; never bring it back.
- github mode never writes to the forge: no PR, comment, webhook, onboarding. Read-only token, findings only on the
  status page. Why: a PR comment on a public repo publishes an unfixed flaw. Price accepted: no mute, no PR as work
  item. No write path there without the owner.
- github mode = one implicit team, slug `github`: DB key + clone dir of every install. Never change it, findings would
  be orphaned. No team word in its UI or docs.
- One data dir per mode. Switching modes on an existing one: not supported, no migration.
- bitbucket mode, `teams.yaml`: secrets as env var names, never values. Unknown key or bad value disables that team
  only, logged `team_disabled` with `team` and `reason`; file faults (unparseable, duplicate slug, two teams claiming
  one repo on one server) abort. github mode: every config fault aborts, nothing is left to run without its one team.
- Every team log line carries the `team` attr, github mode too.
- Forge-specific code only in `internal/bitbucket`, `internal/github`, `config`, `app`; everything else speaks
  `internal/forge`.
- No secret in logs, the DB, `/readyz` or the status page.
- Login = `BACKEND_ADMIN_TOKEN` (required) + optional OIDC, token only while the provider is down. Stateless signed
  cookie (kit's `kit/auth`), no session table, so no revocation; the token derives its key: rotating it logs everyone
  out. Only the status tabs sit behind it; onboarding and webhook (bitbucket mode only) keep their own secrets.
- DB: read `docs/schema.md` first, regenerate per its header; `model.go` comments feed it too. Fields of
  table-bound types are not in it: nothing checks a field against a column. Never edit an applied migration.
- Tests: real SQLite file in `t.TempDir()`, never `:memory:`. Wait on events (`kit/waittest`), never sleeps.
- Probes are exec (`maloney -healthcheck`): kit answers loopback only.
- uid/gid `65532:65532`; bind mounts, never named volumes; no web framework, no ORM.
