# forge-branch-rules – Weak default branch protection

**Category:** Hosting · **Severity:** MED (force push, deletion), LOW (review, CI, admin bypass, tags) · **Automatic fix:** no

## What the check looks for

For a protected default branch it finds out what the protection actually enforces – the classic branch protection and ruleset rules together:

- force push (rewriting history) and deleting the branch are allowed,
- changes do not require an approving review,
- merging does not require passing CI,
- repo admins can bypass the protection (GitHub "Do not allow bypassing", Forgejo/Gitea "block admin merge override"),
- tags are not protected although the repo has tags (releases).

A branch without any protection is reported by `forge-no-branch-protection`. On GitHub, Gitea/Forgejo and GitLab only a repo admin (GitLab: maintainer) can see the protection settings – with a token without these rights the check is skipped with a reason; ruleset rules on GitHub are visible to anyone who can read the repo. GitLab offers required approvals and signatures only in paid tiers, so those stay unknown; "required CI" on GitLab is the "pipelines must succeed" setting.

## Why it matters

A protection that allows force push or deletion does not prevent rewriting history – one stolen token or one mistake is enough. Without required review and CI anything that passes a single account gets into the default branch. An unprotected release tag can be moved to another commit, so different code appears under the same version number.

## Steps

1. Repo settings → Branches / Rules (GitHub), Settings → Branches (Forgejo/Gitea), Settings → Repository → Protected branches (GitLab).
2. Disallow force push and deletion, require review and CI checks and do not let admins bypass the rules.
3. Protect tags with a ruleset targeting "tag" (GitHub), tag protection (Forgejo/Gitea) or Protected tags (GitLab), e.g. for `v*`.
4. In a repo where you work alone required review is pointless – add the finding to the allowlist.
