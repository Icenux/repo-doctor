# forge-unknown-remote – Remote points to an unknown repo

**Category:** Hosting · **Severity:** MED · **Automatic fix:** no

## What the check looks for

The remote belongs to a connected hosting, but the API does not know the repo (404) or the token has no access to it (403) – a deleted, renamed or transferred repo.

## Why it matters

Both push and pull fail, and the backup you think exists does not.

## Steps

1. Check the repo on the hosting's website.
2. Fix the URL: `git remote set-url origin <new-url>`.
3. The repo exists but the token has no access to it (403)? The finding's message includes the reason
   given by the hosting. On GitHub the cause is often a fine-grained token: it belongs to a single owner
   (an account or an organization, see “Resource owner”) and an organization can restrict fine-grained
   tokens, e.g. reject a token with a lifetime over 366 days or require approval. Create a token owned
   by that organization with an allowed lifetime and enter it in the hosting form.
