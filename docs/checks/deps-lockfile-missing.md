# deps-lockfile-missing – Chybí lockfile

**Kategorie:** Bezpečnost · **Severity:** MED (u knihovny LOW) · **Automatická oprava:** ne

## Co kontrola hledá

Manifest deklaruje závislosti (`pyproject.toml`, `package.json`, `Cargo.toml` aplikace, `go.mod`, `Pipfile`, `composer.json` s `"type": "project"`, `Gemfile` bez `*.gemspec` vedle sebe, `pubspec.yaml` s `publish_to: none`), ale vedle něj chybí lockfile (`uv.lock`/`poetry.lock`, `package-lock.json`/`yarn.lock`/`pnpm-lock.yaml`/`bun.lock`, `Cargo.lock`, `go.sum`, `Pipfile.lock`, `composer.lock`, `Gemfile.lock`, `pubspec.lock`).

Knihovny (Composer s jiným typem než `project`, gem, balíček Dartu) lockfile commitovat nemusí, proto se u nich nehlásí.

U npm a Pythonu se knihovna od aplikace pozná jen odhadem, proto se nehlásí vůbec, ale jen jako LOW s vysvětlením. Odhad je záměrně opatrný – v pochybnostech jde o aplikaci (MED):

- **npm:** `package.json` má `name` i `version`, nemá `"private": true`, popisuje, co se publikuje (`main`, `exports`, `module`, `types` nebo `files`), a nemá `workspaces` ani skript `start`.
- **Python:** `pyproject.toml` má `[build-system]` a `[project]` s názvem a nemá spouštěcí bod (`[project.scripts]`, `[project.gui-scripts]`, `[tool.poetry.scripts]`), klasifikátor `Private :: Do Not Upload` ani `[tool.uv] package = false`.
- V obou případech vedle manifestu neleží soubory nasazení (`Dockerfile`, `Containerfile`, `docker-compose.yml`, `compose.yaml`, `Procfile`, `manage.py`).

Lockfile knihovny se do publikovaného balíčku nedostane, takže jejím uživatelům verze nepřipne; pro vývoj a CI knihovny je ale pořád užitečný. Gradle, Maven a NuGet mají zamykání volitelné (`gradle.lockfile`, `packages.lock.json`) – chybějící zámek se u nich nehlásí, ale je-li v repu, jeho závislosti se kontrolují.

## Proč to vadí

Bez lockfilu se při každé instalaci můžou stáhnout jiné verze – build není reprodukovatelný a zranitelnosti nejde spolehlivě ověřit.

## Postup

1. Vygeneruj lockfile (`uv lock`, `npm install`, `cargo generate-lockfile`, `go mod tidy`, `pipenv lock`, `composer update --lock`, `bundle lock`, `dart pub get`).
2. Commitni ho a v CI instaluj přesně podle něj (`uv sync --locked`, `npm ci`).
