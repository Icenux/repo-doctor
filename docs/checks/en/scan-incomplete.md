# scan-incomplete – Incomplete scan

**Category:** Maintenance · **Severity:** LOW · **Automatic fix:** no

## What the check looks for

A history check (secrets, large files) did not finish within the `limits.history_timeout_s` time limit and was stopped cleanly. The secret scanner also reports files it cannot search here: archives and packages (`.zip`, `.tar.gz`, `.jar`, `.whl`…) and text files larger than `limits.max_file_kb`.

## Why it matters

The result of that check may be incomplete – a finding in the unscanned part of the history may have stayed hidden.

## Steps

1. Increase `limits.history_timeout_s` in `config.toml` or in the repo's `.repo-doctor.toml`.
2. Alternatively install `gitleaks`, which is faster on large repos.
3. An archive with secrets does not belong in the repo; for files over the limit increase `limits.max_file_kb`, or add the finding to the allowlist with a reason.
