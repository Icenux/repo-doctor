# docker-hygiene – Dockerfile hygiene

**Category:** Security · **Severity:** MED (secrets in ENV/ARG HIGH) · **Automatic fix:** `.dockerignore` and `USER` in the final stage

## What the check looks for

Checks Dockerfiles for: `FROM` without a tag or with `:latest`, `FROM` with a tag but no digest (LOW), base images without support (`python:3.8`, `node:16`, `ubuntu:18.04`, `debian:buster`, `alpine:3.18`, `centos:7` … per the bundled table `data/eol.json`, also with a digest, MED), `RUN curl … | sh`, running as root (no `USER` in the final stage), secrets in `ENV`/`ARG`, `ADD` from a URL, `chmod 777` (LOW), downloads without certificate verification in `RUN` (`curl -k`, also in an option cluster `-fsSLk` and after `sudo`/`env`, `--insecure`, `wget --no-check-certificate`; the value of another option such as `-okernel.tgz` or `-dkey=1` does not count), `EXPOSE 22` (LOW, each occurrence separately) and a missing `.dockerignore`.

Each finding carries its rule (`kind`: `dockerignore`, `image-eol`, `image-digest`, `image-unpinned`, `env-secret`, `chmod-777`, `insecure-download`, `pipe-to-shell`, `expose-22`, `add-url`, `root-user`); identical findings are grouped into one row on the repo card and in the report by it, different rules stay apart.

## Why it matters

Floating tags break reproducibility and the image author can move a tag to different content at any time, an unsupported image no longer gets security fixes, root in a container widens the impact of a break-in, an `ENV` with a password stays in the image layers and without `.dockerignore` both `.git` and `.env` end up in the build context. Files with mode 777 can be overwritten by any process in the container, a download without certificate verification can be tampered with on the way, and an SSH server in a container is an unnecessary extra way in.

## What the treatment does

1. Adds a `.dockerignore` with the usual entries (`.git`, `.env`, artifacts).
2. Puts `USER 65534:65534` (the nobody user) into the final stage before the first `CMD`/`ENTRYPOINT` (when another `USER`, such as `USER root`, follows it, the line goes to the end of the file so that it takes effect).

## What is left to you

1. Check that the application needs no port below 1024 and no writes outside its own directories.
2. Change tags, digests and `ADD` from a URL by hand – the fix would need the network.

## Steps

1. Pin the image version (`python:3.12-slim`) and its digest: `FROM python:3.12-slim@sha256:…` (get the digest with `docker buildx imagetools inspect python:3.12-slim`); Dependabot / Renovate then keep the digest up to date. Replace an unsupported image with a supported series.
2. Add an unprivileged user (`RUN useradd -r app` + `USER app`).
3. Pass secrets at runtime or via `RUN --mount=type=secret`.
4. Replace `ADD https://…` and `RUN curl … | sh` with a download to a file and a checksum check (`sha256sum -c`); remove `-k` and `--no-check-certificate` (add your own certificate authority to the image).
5. Instead of `chmod 777`, set the owner (`COPY --chown=app`) and only the permissions needed; use `docker exec` instead of SSH.
6. The fix (`f`, `repo-doctor fix`) adds `.dockerignore` and `USER 65534:65534` (user nobody) to the final stage before the first `CMD`/`ENTRYPOINT` (when another `USER`, such as `USER root`, follows it, the line goes to the end of the file so that it takes effect). Check that the app needs no port below 1024 and no writes outside its own directories. Tags, digests, `ADD` from a URL and secrets stay manual: fixing them would need the network (digest, checksum) or knowledge of the app.
