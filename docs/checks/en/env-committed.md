# env-committed – Committed sensitive file

**Category:** Security · **Severity:** HIGH (shell history MEDIUM, databases and dumps MEDIUM/LOW, `.env` and `*.tfvars` with placeholders only LOW, Android debug keystore LOW) · **Automatic fix:** yes

## What the check looks for

Looks among versioned files in every repo, public or private, for:

- `.env`, `.env.*` (except `.env.example`/`.sample`/`.template`);
- private keys and key stores: `*.pem`, `*.key` (except public parts such as `ca.pem`, `fullchain.pem`), `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.kdbx`, `*.ovpn`, `id_rsa`, `id_ed25519` and similar. The exception is the Android debug keystore – exactly `debug.keystore` next to a module's `build.gradle`/`build.gradle.kts` or in an `.android` folder: the Android Gradle plugin generates it with the publicly known password `android` (alias `androiddebugkey`), so it hides nothing and is reported only as LOW, likely (do not sign releases with it). A keystore with any other name (`release.keystore`, `Debug.keystore`, `my-debug.keystore`) or elsewhere is a signing key and stays HIGH;
- credentials: `credentials.json`, `credentials` (also `.aws/credentials`), `.netrc`, `.pgpass`, `.pypirc`, `.git-credentials`, `.htpasswd`, `secrets.yml`, `service-account.json`, `terraform.tfvars`;
- `.npmrc` only with a token (`_authToken`, `_auth`, `_password`; a reference to a variable such as `${NPM_TOKEN}` is fine), `.docker/config.json` only with an `auth` or `identitytoken` entry;
- Terraform state (`*.tfstate`, `*.tfstate.backup`), kubeconfig (`kubeconfig`, `kubeconfig.yaml`, `kubeconfig.yml`, `*.kubeconfig`, `*.kubeconfig.yaml`, `*.kubeconfig.yml`, `.kube/config`; by name, the content is not assessed) and WireGuard configurations (a `*.conf` file with an `[Interface]` section and `PrivateKey`);
- shell history (`.bash_history`, `.zsh_history`) – MEDIUM;
- databases and dumps: `*.sqlite`, `*.sqlite3`, `*.db`, `*.dump` from 64 kB (MEDIUM) and `*.sql` from 1 MB (LOW). Smaller files, `Thumbs.db` and files in `migrations/` or `schema/` folders are not reported – they are usually a schema or an empty database.

For `.env`, `.env.*`, `*.env` and `terraform.tfvars` the content counts too (#252); a file over `limits.max_file_kb` or a binary one is judged by its name only (HIGH, certain):

- if the `secrets-tree` scanner (the same rules and entropy) finds a secret in it, the finding is HIGH with the same confidence as in `secrets-tree` (one step lower in tests and examples);
- a value under a key such as `PASSWORD`, `SECRET`, `TOKEN`, `API_KEY`, `client_secret`, also glued together (`DBPASSWORD`, `GITHUBTOKEN`, `MYSQLPWD`) or ending in `_KEY` (`LICENSE_KEY`; not data keys such as `PRIMARY_KEY`, `SORT_KEY`), a password in a URL (everything between `://` and the last `@`, including `/`, `@` or `:`; only an empty, default development, whole placeholder or variable reference password is innocent), a random user (token) in a URL, or a long random value under another key → HIGH, **likely**. Under a key whose last word is a password (`DB_PASSWORD`, `PIN`, `API_KEY`, `DBPASSWORD`) even a small number is a secret (`DB_PASSWORD=1234`, `PIN=4821`); where the secret word only qualifies another value (`PASSWORD_MIN_LENGTH`, `TOKEN_TTL`, `PIN_LENGTH`), a number is fine. Short ambiguous words (`pass`, `auth`, `salt`, `pin`) count only as a whole word, so `BYPASS_CACHE`, `COMPASS_MODE`, `AUTHOR`, `PING` and `SPINNER` are not secrets; `TOKENIZER` is a setting, not a token, and a bare `PWD`/`OLDPWD` is the shell working directory (`DB_PWD` is a password);
- only empty, placeholder (the whole value: `<project_id_here>`, `{{ token }}`, `xxxx`, `changeme`, `your-…-here`; `changeme-<token>` is not a placeholder), variable references (`$VAR`, `${VAR}`, `$(…)`, `${VAR:-default}` only with an innocent default), boolean and null (`true`, `false`, `none`, `null`) or small numeric values under a key that is not a password, short words and default development passwords (`postgres`) → **LOW, guess**: the current content gives nothing away, it just does not belong in git (an earlier version of the file in history may still have held real secrets). It does not put the repo into the HIGH band.

Private keys, Terraform state, kubeconfig and other files that are sensitive by nature are always reported as HIGH, certain – their content is not judged. The finding fingerprint (allowlist) does not change with the severity or confidence.

## Why it matters

These files almost always contain passwords, tokens or private keys. Terraform state and kubeconfig always hold secrets in plain text, even in a private repo – one clone, backup or visibility change is enough. Shell history tends to be full of passwords typed on the command line, database dumps contain users' personal data. Versioning spreads them everywhere the repo goes.

## What the treatment does

1. In a new branch it stops tracking the file (`git rm --cached`) and adds it to `.gitignore`.
2. The file stays on disk; after a local merge or sync repo-doctor restores it from the same commit.

## What is left to you

1. Treat the passwords and keys from the file as leaked and replace them with the provider.
2. To get them out of history too, see `explain secrets-history` (repo-doctor does not rewrite history).

## What is left to you for a guess

1. The current content looks harmless, but if the file ever held real values, they stay in history – rotate them. The `secrets-history` check looks for them there (`explain secrets-history`).
2. Do not put real secrets into the file; they belong in environment variables, a password manager or a file outside the repo.

## Steps

1. The fix (`f`) adds the files to `.gitignore` and removes them from git (`git rm --cached`) – they stay on disk. For unambiguous types (`*.tfstate`, `*.tfstate.backup`, `*.kdbx`, `*.pfx`, `*.p12`, `*.jks`, `*.keystore`, `.git-credentials`, `.pypirc`, `.netrc`, `.pgpass`, shell history) it adds a general pattern so that another such file does not get into git; other files are added by their path.
   Note: the commit that stops tracking a file deletes it from disk on merge, `git pull` or checkout of the fix branch. Local merge (`L` on the Publishing fixes page) and Sync in repo-doctor (and MCP `sync_ff`) restore such a file right after the fast-forward from the original commit – untracked, ignored, readable only by the owner – and the dialog lists it beforehand. After a merge with other tools restore it yourself: `git show <commit before the fix>:.env > .env` (the exact command is in the commit and PR description).
2. Treat the secrets in them as leaked and rotate them.
3. To remove them from history, proceed as for `secrets-history`.
4. Terraform state belongs in a remote backend (S3, GCS, Terraform Cloud…), not in git.
