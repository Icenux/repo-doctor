# compose-risks – Risky Docker Compose settings

**Category:** Security · **Severity:** MED · **Automatic fix:** database port on `127.0.0.1` only (short form)

## What the check looks for

Parses `docker-compose*.yml` and `compose*.yaml` files (`yaml.safe_load`) and, for each service, looks for: `privileged: true`, a mounted `docker.sock`, `network_mode: host`, `cap_add: ALL` or `SYS_ADMIN`, and a database or cache port (3306, 5432, 6379, 27017, 9200, 11211...) published on all interfaces, i.e. without `127.0.0.1:`. It also reports `pid: host`, `security_opt` with `seccomp:unconfined` or `apparmor:unconfined`, a mounted host root (`/`), a password or token hard-coded in `environment:` (HIGH; `${...}` references, paths and `*_FILE` are not reported) and an image without a tag or with `:latest` (LOW; services with `build:` are not reported). Dockerfiles are covered by the `docker-hygiene` check.

A Compose file that is not valid YAML (conflict markers, wrong indentation) is reported as `scan-incomplete` with the list of files, so the repo does not look checked. Templates with `{{ … }}` are skipped.

Each finding carries its rule (`kind`, the same name as in the finding key, e.g. `db-exposed`); identical findings are grouped into one row on the repo card and in the report by it, different rules stay apart.

## Why it matters

A privileged container or `docker.sock` effectively gives the container root on the host; whoever breaks the application controls the whole machine. A database open on all interfaces is reachable from the whole internet on a public server. `pid: host`, disabled seccomp and a mounted root disk break container isolation just like `privileged`. A password in `environment:` is in the repository in plain text and `docker inspect` shows it to anyone.

## What the treatment does

1. Rewrites the short form of a database port (`- "5432:5432"`) to `"127.0.0.1:5432:5432"`.
2. It parses the new file again and checks that no database is published and the services stayed the same.

## What is left to you

1. Change the long port form, ports from variables and the other rules (privileged, docker.sock, host network) by hand.

## Steps

1. Remove `privileged`; if a service needs one capability, add just that `cap_add`.
2. Publish a database port on loopback only: `"127.0.0.1:5432:5432"`, or do not publish it and put the services on a shared network.
3. Mount `docker.sock` only where unavoidable (preferably through a socket proxy).
4. Move passwords to `.env` (outside git) and reference them as `${VARIABLE}`, or use `secrets:`.
5. Pin the image to a version (`postgres:16`, ideally with a digest).
6. The fix (`f`, `repo-doctor fix`) rewrites the short form of a database port (`- "5432:5432"`) to `"127.0.0.1:5432:5432"` and checks that the new file no longer publishes the database. Only services where this works are marked fixable; other services in the same file do not block the fix and the preview says why. The long form (`host_ip: 127.0.0.1`) and a port list on one line (`ports: ["3306:3306"]`) stay manual; the other rules change how the service behaves, so no fix is offered for them.
