# 2Homes-Legal: agent rules

Public repo. **GitHub Pages publishes `main` as-is: anything that reaches `main` is published legal text within about a minute.**
Legal text is Troy's to publish. Agents propose changes in pull requests; Troy reviews and merges, and that merge is the publish.
These rules are enforced by `.claude/settings.json`, the hooks in `.claude/hooks/` (safety check M8) and the protect-main ruleset.
This file lives in `.claude/` (Claude Code loads it from there) so that GitHub Pages, which skips dot-folders, does not publish it.

## Never
- Commit, merge, rebase, reset or cherry-pick on `main`, or push to `main` / `gh-pages`. Never force-push or delete remote branches.
  Never `gh pr merge` or `gh-agent pr merge`.
- Change repo, Pages or ruleset settings, `.github/**` (CODEOWNERS), `.claude/**`, `CNAME`, `_config.yml` or `.nojekyll`.
  The shell may not touch those paths at all; use the Read tool to look at them.
- Rename or delete the published pages `index.html`, `privacy.html`, `terms.html`, `support.html`. Shipped iOS builds
  (Login, Settings, Paywall) and twohomestogether.com link to them.
- Push text that still contains draft markers: `[NOW]`, `[AT RELEASE]`, `[CONFIRM]`, `TODO` or placeholders such as `[Your State]`.
  The push hook scans `*.html` and refuses.
- Invent legal facts (entity, addresses, retention periods, contacts). Use only text from a Troy-approved draft.

## Always
- Branch as `leg/<topic>` (or `chore/<topic>` for tooling) from up-to-date `main`; one PR per policy change.
- Push with an explicit refspec: `git push origin refs/heads/<branch>:refs/heads/<branch>`.
- Open the PR with `~/Server/Scripts/github/gh-agent pr create`. The PR body states what changed in plain English,
  where the text came from, and that **merging publishes**.
- In the final commit, set the page's `<p class="last-updated">Last Updated: …</p>` to the planned merge date.
- Keep pages static: inline CSS only; no JavaScript, external fonts, scripts or trackers.
- The iOS repo (`2Homes/docs/*.html`, `PRIVACY_POLICY.md`) holds older copies. Note any drift in the PR; don't edit that repo from here.
