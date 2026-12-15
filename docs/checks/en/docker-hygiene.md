# docker-hygiene – Dockerfile hygiene

**Category:** Security · **Severity:** MED (secrets in ENV/ARG HIGH) · **Automatic fix:** `.dockerignore` only

## What the check looks for

Checks Dockerfiles for: `FROM` without a tag or with `:latest`, running as root (no `USER` in the final stage), secrets in `ENV`/`ARG`, `ADD` from a URL, `chmod 777` (LOW), downloads without certificate verification in `RUN` (`curl -k`, `--insecure`, `wget --no-check-certificate`), `EXPOSE 22` (LOW) and a missing `.dockerignore`.

## Why it matters

Floating tags break reproducibility, root in a container widens the impact of a break-in, an `ENV` with a password stays in the image layers and without `.dockerignore` both `.git` and `.env` end up in the build context. Files with mode 777 can be overwritten by any process in the container, a download without certificate verification can be tampered with on the way, and an SSH server in a container is an unnecessary extra way in.

## Steps

1. Pin the image version (`python:3.12-slim`, ideally with a digest `@sha256:…`).
2. Add an unprivileged user (`RUN useradd -r app` + `USER app`).
3. Pass secrets at runtime or via `RUN --mount=type=secret`.
4. Replace `ADD https://…` with `RUN curl` and a checksum check; remove `-k` and `--no-check-certificate` (add your own certificate authority to the image).
5. Instead of `chmod 777`, set the owner (`COPY --chown=app`) and only the permissions needed; use `docker exec` instead of SSH.
6. The fix (`f`) only adds `.dockerignore`; Dockerfile changes are suggestions.
