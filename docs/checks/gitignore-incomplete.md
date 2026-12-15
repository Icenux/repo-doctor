# gitignore-incomplete – Neúplný .gitignore

**Kategorie:** Údržba · **Severity:** MED (chybí `.env` a v repu neignorovaný `.env` leží), jinak LOW · **Automatická oprava:** ano

## Co kontrola hledá

Podle ekosystému ověří (`git check-ignore`), že jsou ignorované běžné položky: `.env`, `.env.*` a dále `__pycache__/`, `.venv/`, `dist/` (Python; `dist/` jen u balíčku s `[build-system]` v `pyproject.toml` nebo se `setup.py`), `node_modules/`, `dist/` (Node), `target/` (Rust), `*.test` (Go). Globální excludes uživatele se nepočítají – nesdílí se s ostatními. Závažnost MED má nález jen tehdy, když chybí pravidlo pro `.env` a v pracovním stromu skutečně leží neignorovaný soubor `.env…` (kromě `.example`, `.sample`, `.template`, `.dist`); jinak jde o prevenci a nález je LOW.

## Proč to vadí

Chybějící pravidla vedou k omylem commitnutým tajemstvím a zbytečně velkým repozitářům.

## Co udělá léčba

1. Doplní do `.gitignore` chybějící pravidla (např. `.env`, adresáře nástrojů); co už pravidla pokrývají, nepřidává.

## Postup

1. Oprava (`f`) doplní chybějící řádky do samostatného bloku s komentářem `# repo-doctor: doplněno <datum>`, bez duplicit.
