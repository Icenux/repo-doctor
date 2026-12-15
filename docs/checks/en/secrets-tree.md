# secrets-tree – Secrets in current files

**Category:** Security · **Severity:** HIGH · **Automatic fix:** no

## What the check looks for

Goes through tracked and untracked (not ignored) files and looks for API keys and tokens (AWS, GitHub, GitLab, Slack including `xapp-`, OpenAI, Anthropic, Stripe, Google API, Azure storage and connection strings, DigitalOcean, npm, PyPI, Discord, Telegram, SendGrid, Twilio, Mailgun, Tailscale, Hugging Face), private SSH/PGP keys, Google Cloud service account keys (JSON), age private keys, JWTs, connection strings with a password, `_authToken`/`_auth` in `.npmrc`, `auth` credentials in the Docker configuration (`.docker/config.json`) and generic high-entropy secrets. The built-in rules work without any other program; if `gitleaks` is installed, its detection is used. Lockfiles are skipped, as are lines marked `gitleaks:allow` or `repo-doctor:allow`. In test fixtures (`fixtures/`, `testdata/`, `__snapshots__/`, `*.snap`) only secrets with an unambiguous format are reported (private keys, tokens with a provider prefix); generic entropy rules, connection strings, AWS secret keys and JWTs are skipped there because they are mostly test data. Jupyter notebooks (`.ipynb`) are scanned cell by cell – source and text outputs, without images – and browser network recordings (`.har`) by the `Authorization`, `Cookie`, `Set-Cookie` and `X-Api-Key` headers and cookies; both also with `gitleaks` installed and up to 16 times the `max_file_kb` limit. Archives and packages (`.zip`, `.tar.gz`, `.jar`, `.whl`…) are not unpacked and text files over `limits.max_file_kb` are not read (`gitleaks` has a limit in whole MB, so it is rounded up there); both are reported as `scan-incomplete` so that a repo without findings does not look fully checked. Obviously made-up values (`abcdef…`, `123456…`, `9f8e7d6c5b4a`, truncated `abc...xyz`) are not reported, including those found by `gitleaks`; the report shows how many were hidden (`Hidden as obviously made-up values`) and the filter can be turned off with `hide_fake_secrets = false` in `config.toml`. The option only changes findings from `gitleaks`: the built-in rules do not treat such values as secrets at all, just like the Azurite key below. A real weak password such as `Company123456` is still reported. The publicly known development key of the Azure Storage emulator (Azurite) is not reported.

One secret is one finding. If the same secret is also in the history, the finding has the field `in_history_since` (the commit since which it is in the history) and `secrets-history` does not report it separately. If another check reports the same secret on the same line (`ENV`/`ARG` in a Dockerfile in `docker-hygiene`, a secret in a Terraform variable default or a password outside the vault in `iac-risks`, a hard-coded `SECRET_KEY` in `python-risks`), its message is in the field `also_reported_by` and it is not counted twice in the number of findings or in the score. Finding fingerprints do not change, existing allowlist entries keep working.

## Why it matters

A secret in a versioned file gets into every clone, backup and fork. Once committed, it stays in history even after deletion.

## Steps

1. Revoke the key right away and generate a new one – rotation is always necessary, even if the repo is not public.
2. Move the value to an environment variable, a password manager (`pass`) or a file outside the repo.
3. Add the file to `.gitignore`; if it is already committed, also deal with the `secrets-history` check.
4. If it is a false alarm, add the finding to the allowlist (`a` on the repo card) with a reason.
