# unsigned-commits – Unsigned commits and tags on the default branch

**Category:** Security · **Severity:** LOW · **Automatic fix:** no

## What the check looks for

The last 100 commits of the default branch and all tags, locally and without network. It reports unsigned commits when the repo has adopted signing (some commits are signed) or when the branch protection on the hosting requires signatures. It reports tags when some are signed and others are not (a lightweight tag cannot be signed). A repo that does not sign at all and whose hosting does not require signatures is not reported.

The check only finds out whether a commit or tag has a signature (GPG, SSH or X.509) – it does not verify it and does not run `gpg` or `ssh-keygen`.

## Why it matters

A signature proves that a commit or release really comes from you. When the history mixes signed and unsigned commits, an unsigned one may be forged (anyone can set the author name and e-mail) and nobody notices.

## Steps

1. Enable signing: `git config commit.gpgsign true` and `git config tag.gpgSign true` (with `gpg.format = ssh` an SSH key is enough).
2. Add the key to the hosting as a signing key so that commits show as verified.
3. Do not rewrite older unsigned commits in published history – add the finding to the allowlist.
