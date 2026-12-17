# dependency-bot-missing – Bez automatických aktualizací závislostí

**Kategorie:** Údržba · **Severity:** LOW · **Automatická oprava:** ano

## Co kontrola hledá

Platí pro repa, která mají aspoň jeden remote a manifest závislostí (`pyproject.toml`, `requirements*.txt`, `Pipfile`, `package.json`, `Cargo.toml`, `go.mod`, `composer.json`, `Gemfile`, `pom.xml`, `build.gradle(.kts)`, `libs.versions.toml`, `*.csproj`, `packages.lock.json`, `pubspec.yaml`, `Dockerfile`), ale ani `.github/dependabot.yml`, ani konfiguraci Renovate (`renovate.json`, `.renovaterc`, `.github/renovate.json`, klíč `renovate` v `package.json`).

## Proč to vadí

Bez bota se závislosti a základní image aktualizují jen když si někdo vzpomene. Bezpečnostní opravy pak do projektu doputují s měsíčním nebo ročním zpožděním.

## Co udělá léčba

1. Na GitHubu přidá `.github/dependabot.yml` pro nalezené ekosystémy, jinde `renovate.json`.

## Co zbývá na tobě

1. Renovate musí na hostingu běžet (aplikace, runner nebo vlastní instance) – soubor jen určuje pravidla.

## Postup

1. GitHub: přidej `.github/dependabot.yml` (ekosystémy `pip`/`npm`/`cargo`/`gomod`/`docker`/`github-actions`).
2. Forgejo, GitLab a ostatní: nasaď Renovate a přidej `renovate.json`.
3. Nastav skupiny a týdenní frekvenci, ať PR nezahlcují.
4. Léčba (`f`, `repo-doctor fix`) přidá u repa na GitHubu `.github/dependabot.yml` s ekosystémy podle manifestů v repu (až 10 adresářů, `uv` místo `pip`, kde je `uv.lock`, a `github-actions`), jinde `renovate.json` s `config:recommended` (Renovate musí na hostingu běžet).
