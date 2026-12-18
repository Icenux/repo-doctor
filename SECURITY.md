# Security policy

## Supported versions

Only the latest release gets security fixes. Please update before reporting.

## Reporting a vulnerability

Please do **not** open a public issue for a security problem.

Report it privately through GitHub: open the repository's **Security** tab and choose
**Report a vulnerability** (private vulnerability reporting). Describe what you found, how to
reproduce it and which version you used. Never include real secrets or tokens in the report –
masked values are enough.

You can expect a first answer within a week. Once a fix is released, the advisory is published
with credit to the reporter unless you ask to stay anonymous.

## Scope

repo-doctor reads your repositories and, only after you confirm it, changes them. Reports about
the following are especially welcome:

- a secret, token or e-mail address that leaves the machine or shows up unmasked in a report, log
  or the MCP server output,
- a repository's content (file names, hooks, config, commit messages) making repo-doctor run code
  or write outside the repository,
- a fix, push or merge happening without the confirmation dialog,
- network access in offline mode or to a host that is not allowed.
