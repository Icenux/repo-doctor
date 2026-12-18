# scan-incomplete – Incomplete scan

**Category:** Maintenance, Security for security checks · **Severity:** LOW, MEDIUM for security checks · **Automatic fix:** no

## What the check looks for

A history check (secrets, large files) did not finish within the `limits.history_timeout_s` time limit and was stopped cleanly. The secret scanner also reports files it cannot search here: archives and packages (`.zip`, `.tar.gz`, `.jar`, `.whl`…) and text and binary files larger than `limits.max_file_kb` (except images, audio, video, fonts and PDFs). The Gradle and Maven wrapper jar at its place (`…/gradle/wrapper/gradle-wrapper.jar`, `…/.mvn/wrapper/maven-wrapper.jar`, at the root or in a subfolder) does not count, but only when `gradle-wrapper.properties` or `maven-wrapper.properties` is tracked next to it; a jar without it is reported.

The severity depends on the check: for security checks (secrets in the tree and in history, static analysis) the finding is **MEDIUM** in the Security category and the Dashboard shows **incomplete scan** next to the repo name. A repo whose secret scan did not finish therefore never looks clean. For other checks (large files in history) it stays LOW in the Maintenance category. It also stays LOW when only the listing is incomplete – static analysis shows the first 50 findings, `email-exposure` only goes through the latest commits and reports it together with findings.

## Why it matters

The result of that check may be incomplete – a finding in the unscanned part of the history may have stayed hidden. A repo “without findings” with an incomplete security scan may not be clean.

## Steps

1. Increase `limits.history_timeout_s` in `config.toml` or in the repo's `.repo-doctor.toml`.
2. Alternatively install `gitleaks`, which is faster on large repos.
3. An archive with secrets does not belong in the repo; for files over the limit increase `limits.max_file_kb`, or add the finding to the allowlist with a reason.
