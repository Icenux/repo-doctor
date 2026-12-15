# env-committed – Committed sensitive file

**Category:** Security · **Severity:** HIGH (shell history MEDIUM, databases and dumps MEDIUM/LOW) · **Automatic fix:** yes

## What the check looks for

Looks among versioned files in every repo, public or private, for:

- `.env`, `.env.*` (except `.env.example`/`.sample`/`.template`);
- private keys and key stores: `*.pem`, `*.key` (except public parts such as `ca.pem`, `fullchain.pem`), `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.kdbx`, `*.ovpn`, `id_rsa`, `id_ed25519` and similar;
- credentials: `credentials.json`, `credentials` (also `.aws/credentials`), `.netrc`, `.pgpass`, `.pypirc`, `.git-credentials`, `.htpasswd`, `secrets.yml`, `service-account.json`, `terraform.tfvars`;
- `.npmrc` only with a token (`_authToken`, `_auth`, `_password`; a reference to a variable such as `${NPM_TOKEN}` is fine), `.docker/config.json` only with an `auth` or `identitytoken` entry;
- Terraform state (`*.tfstate`, `*.tfstate.backup`), kubeconfig (`kubeconfig`, `*.kubeconfig`, `.kube/config`) and WireGuard configurations (a `*.conf` file with an `[Interface]` section and `PrivateKey`);
- shell history (`.bash_history`, `.zsh_history`) – MEDIUM;
- databases and dumps: `*.sqlite`, `*.sqlite3`, `*.db`, `*.dump` from 64 kB (MEDIUM) and `*.sql` from 1 MB (LOW). Smaller files, `Thumbs.db` and files in `migrations/` or `schema/` folders are not reported – they are usually a schema or an empty database.

## Why it matters

These files almost always contain passwords, tokens or private keys. Terraform state and kubeconfig always hold secrets in plain text, even in a private repo – one clone, backup or visibility change is enough. Shell history tends to be full of passwords typed on the command line, database dumps contain users' personal data. Versioning spreads them everywhere the repo goes.

## What the treatment does

1. In a new branch it stops tracking the file (`git rm --cached`) and adds it to `.gitignore`.
2. The file stays on disk; after a local merge or sync repo-doctor restores it from the same commit.

## What is left to you

1. Treat the passwords and keys from the file as leaked and replace them with the provider.
2. To get them out of history too, see `explain secrets-history` (repo-doctor does not rewrite history).

## Steps

1. The fix (`f`) adds the files to `.gitignore` and removes them from git (`git rm --cached`) – they stay on disk. For unambiguous types (`*.tfstate`, `*.tfstate.backup`, `*.kdbx`, `*.pfx`, `*.p12`, `*.jks`, `*.keystore`, `.git-credentials`, `.pypirc`, `.netrc`, `.pgpass`, shell history) it adds a general pattern so that another such file does not get into git; other files are added by their path.
   Note: the commit that stops tracking a file deletes it from disk on merge, `git pull` or checkout of the fix branch. Local merge (`L` on the Publishing fixes page) and Sync in repo-doctor (and MCP `sync_ff`) restore such a file right after the fast-forward from the original commit – untracked, ignored, readable only by the owner – and the dialog lists it beforehand. After a merge with other tools restore it yourself: `git show <commit before the fix>:.env > .env` (the exact command is in the commit and PR description).
2. Treat the secrets in them as leaked and rotate them.
3. To remove them from history, proceed as for `secrets-history`.
4. Terraform state belongs in a remote backend (S3, GCS, Terraform Cloud…), not in git.
