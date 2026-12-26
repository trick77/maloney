package onboarding

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/trick77/maloney/internal/forge"
	"github.com/trick77/ship/kit/logging"
)

// httpDetailCap bounds how much of a failing response body reaches a row's
// detail. Counted in runes, not bytes, so a multi-byte body is not cut
// mid-character.
const httpDetailCap = 200

// httpDetail renders a failure of the forge as "HTTP <status>: <capped body>".
func httpDetail(err error) string {
	var se *forge.StatusError
	if !errors.As(err, &se) {
		return err.Error()
	}
	body := se.Body
	if r := []rune(body); len(r) > httpDetailCap {
		body = string(r[:httpDetailCap])
	}
	return fmt.Sprintf("HTTP %d: %s", se.Status, body)
}

// failed is a failed row for target with msg as its detail.
func failed(target Target, msg string) TargetResult {
	return TargetResult{target, "failed", msg, []string{}}
}

// Status reports one target: owned, writable by the bot, and the state of its
// webhook. It only returns an error for a transport failure in the
// project-hook guard; Run turns that into a row.
func (o *Onboarder) Status(ctx context.Context, target Target) (StatusRow, error) {
	claim := o.claim(ctx, target)
	stray := []string{}
	foreign := []string{}
	if !claim.Owned {
		return StatusRow{target, false, false, notOwnedReason(target, claim), stray, foreign}, nil
	}
	refused, err := o.refuseRepoTarget(ctx, target, claim)
	if err != nil {
		if s := forge.Status(err); s != 0 {
			return StatusRow{target, true, claim.BotCanWrite,
				fmt.Sprintf("project hook check HTTP %d", s), stray, foreign}, nil
		}
		// A status error is a verdict, above. A transport failure is not: it
		// escapes to Run, which files it as an error row.
		return StatusRow{}, err
	}
	if refused != "" {
		return StatusRow{target, true, claim.BotCanWrite, "blocked: " + refused, stray, foreign}, nil
	}

	var webhook string
	hooks, err := o.admin.Hooks(ctx, target.Project, target.Repo)
	switch {
	case err != nil && forge.Status(err) != 0:
		webhook = fmt.Sprintf("HTTP %d", forge.Status(err))
	case err != nil:
		webhook = fmt.Sprintf("error: %v", err)
	default:
		existing := o.findHook(hooks)
		switch {
		case existing == nil:
			webhook = "missing"
		case !o.isOurs(existing):
			webhook = "foreign: " + hookURL(existing)
		default:
			if diff := o.drift(existing); len(diff) == 0 {
				webhook = "ok"
			} else {
				webhook = "stale: " + strings.Join(diff, "; ")
			}
		}
	}

	if target.IsProject() && !strings.HasPrefix(webhook, "HTTP ") && !strings.HasPrefix(webhook, "error: ") {
		// The hook verdict above stands on its own; a failure here only means
		// the repo-level check is unknown, which is not healthy either.
		found, fgn, err := o.StrayRepoHooks(ctx, target.Project)
		switch {
		case err != nil && forge.Status(err) != 0:
			webhook += fmt.Sprintf(" (repo hooks unchecked: HTTP %d)", forge.Status(err))
		case err != nil:
			webhook += fmt.Sprintf(" (repo hooks unchecked: %v)", err)
		default:
			if fgn != nil {
				foreign = fgn
			}
			for _, s := range found {
				stray = append(stray, s.Target.Key())
			}
		}
	}
	return StatusRow{target, claim.Owned, claim.BotCanWrite, webhook, stray, foreign}, nil
}

// Onboard puts the webhook on one target, granting the bot write access
// first when asked to. It only returns an error for a transport failure in
// the project-hook guard or in the grant.
func (o *Onboarder) Onboard(ctx context.Context, target Target) (TargetResult, error) {
	claim := o.claim(ctx, target)
	if !claim.Owned {
		return TargetResult{target, "skipped", notOwnedReason(target, claim), []string{}}, nil
	}
	refused, err := o.refuseRepoTarget(ctx, target, claim)
	if err != nil {
		if forge.Status(err) != 0 {
			return failed(target, "project hook check "+httpDetail(err)), nil
		}
		return TargetResult{}, err
	}
	if refused != "" {
		return TargetResult{target, "skipped", refused, []string{}}, nil
	}

	var notes []string
	bot := o.bot.BotUsername()
	if !claim.BotCanWrite {
		// The forge's own word for the permission comes back with the grant.
		label := botPermission(o.team, target)
		if !o.opts.GrantBot {
			return TargetResult{target, "skipped", fmt.Sprintf(
				"%s cannot write to it; grant %s %s on the forge or run grant-bot", bot, bot, label), []string{}}, nil
		}
		if !o.opts.DryRun {
			granted, err := o.admin.GrantWrite(ctx, target.Project, target.Repo, bot)
			if err != nil {
				if forge.Status(err) != 0 {
					return failed(target, fmt.Sprintf("grant %s to %s: %s", label, bot, httpDetail(err))), nil
				}
				return TargetResult{}, err
			}
			label = granted
			o.log.InfoContext(ctx, "bot_granted", "target", target.Key(), "bot", bot, "permission", label)
			if !target.IsProject() {
				if err := o.bot.AcceptAccess(ctx, target.Project, target.Repo); err != nil {
					if forge.Status(err) != 0 {
						return failed(target, fmt.Sprintf("accept %s as %s: %s", label, bot, httpDetail(err))), nil
					}
					return TargetResult{}, err
				}
			}
			// The grant went to the configured name: it reaches the bot only
			// if its token belongs to that account.
			access, err := o.admin.Access(ctx, target.Project, target.Repo, bot)
			if err != nil {
				if forge.Status(err) != 0 {
					return failed(target, fmt.Sprintf("read the access of %s after granting %s: %s", bot, label, httpDetail(err))), nil
				}
				return TargetResult{}, err
			}
			if !access.CanWrite {
				return failed(target, fmt.Sprintf("%s was granted %s but still cannot write: "+
					"is `username` the account the token belongs to, and is the invitation accepted?", bot, label)), nil
			}
		}
		notes = append(notes, fmt.Sprintf("%s granted %s", bot, label))
	}

	webhookID, diff, err := o.UpsertWebhook(ctx, target)
	if err != nil {
		var fh *ForeignHook
		switch {
		case errors.As(err, &fh):
			return failed(target, fh.Msg), nil
		case forge.Status(err) != 0:
			return failed(target, "upsert webhook "+httpDetail(err)), nil
		default:
			return failed(target, fmt.Sprintf("upsert webhook: %v", err)), nil
		}
	}

	switch {
	case len(diff) == 1 && diff[0] == "create":
		notes = append([]string{fmt.Sprintf("webhook created (id=%d)", webhookID)}, notes...)
	case len(diff) > 0:
		notes = append([]string{fmt.Sprintf("webhook updated (id=%d)", webhookID)}, notes...)
	default:
		notes = append([]string{"webhook already up to date"}, notes...)
	}

	if target.IsProject() && !o.opts.NoPrune {
		pruned, err := o.PruneRepoHooks(ctx, target.Project)
		if err != nil {
			notes = append(notes, fmt.Sprintf("prune of repo hooks failed: %v", err))
		} else if len(pruned) > 0 {
			notes = append(notes, fmt.Sprintf(
				"pruned %d repo hook(s): %s", len(pruned), strings.Join(pruned, ", ")))
		}
	}

	prefix := ""
	if o.opts.DryRun {
		prefix = "dry-run: "
	}
	return TargetResult{target, "ok", prefix + strings.Join(notes, ", "), diff}, nil
}

// Remove deletes this instance's webhook from the target. A no-op if absent,
// and a foreign hook is left alone.
func (o *Onboarder) Remove(ctx context.Context, target Target) (TargetResult, error) {
	hooks, err := o.admin.Hooks(ctx, target.Project, target.Repo)
	if err != nil {
		if forge.Status(err) != 0 {
			return failed(target, "list webhooks "+httpDetail(err)), nil
		}
		return failed(target, fmt.Sprintf("list webhooks: %v", err)), nil
	}
	existing := o.findHook(hooks)
	if existing == nil {
		detail := fmt.Sprintf("no %s webhook found", quoted(o.opts.WebhookName))
		if !o.team.Forge.WholeProjects() { // such a forge's hooks have no name
			detail = "no webhook of this instance found"
		}
		return TargetResult{target, "skipped", detail, []string{}}, nil
	}
	if !o.isOurs(existing) {
		return TargetResult{target, "skipped", fmt.Sprintf(
			"%s webhook points at another maloney instance (%s), left alone",
			quoted(o.opts.WebhookName), hookURL(existing)), []string{}}, nil
	}
	webhookID, err := hookID(existing)
	if err != nil {
		return TargetResult{}, err
	}
	if o.opts.DryRun {
		return TargetResult{target, "ok",
			fmt.Sprintf("dry-run: would remove webhook id=%d", webhookID), []string{}}, nil
	}
	if err := o.admin.DeleteHook(ctx, target.Project, target.Repo, webhookID); err != nil {
		if forge.Status(err) != 0 {
			return failed(target, "delete webhook "+httpDetail(err)), nil
		}
		return failed(target, fmt.Sprintf("delete webhook: %v", err)), nil
	}
	o.log.InfoContext(ctx, "webhook_removed", "target", target.Key(), "id", webhookID)
	return TargetResult{target, "ok", fmt.Sprintf("webhook removed: id=%d", webhookID), []string{}}, nil
}

// Run applies action to every target in order, one failure never aborting
// the rest. It returns the rows (StatusRow for "status", TargetResult
// otherwise), the rendered table and whether the result is healthy.
//
// Run is sequential: a whole project's repos can be onboarded in one request
// and the forge sees one write at a time.
func Run(ctx context.Context, o *Onboarder, action Action, targets []Target) (rows []StatusRow, results []TargetResult, text string, healthy bool) {
	if action == ActionStatus {
		rows = make([]StatusRow, 0, len(targets))
		for _, target := range targets {
			row, err := o.Status(ctx, target)
			if err != nil {
				o.log.ErrorContext(ctx, "onboard_unexpected_error", "target", target.Key(), logging.Err(err))
				// The error row loses the claim: owned and bot both come back
				// false even when the target was owned.
				row = StatusRow{target, false, false, fmt.Sprintf("error: %v", err), []string{}, []string{}}
			}
			rows = append(rows, row)
		}
		return rows, nil, RenderStatus(rows), StatusHealthy(rows)
	}

	step := o.Onboard
	if action == ActionRemove {
		step = o.Remove
	}
	results = make([]TargetResult, 0, len(targets))
	for _, target := range targets {
		res, err := step(ctx, target)
		if err != nil {
			o.log.ErrorContext(ctx, "onboard_unexpected_error", "target", target.Key(), logging.Err(err))
			res = failed(target, fmt.Sprintf("unexpected error: %v", err))
		}
		results = append(results, res)
	}
	return nil, results, RenderResults(results), ResultsHealthy(results)
}
