# tests-not-in-ci – Testy existují, ale CI je nespouští

**Kategorie:** Údržba · **Severity:** LOW · **Automatická oprava:** ne

## Co kontrola hledá

Platí, když repo má testy i CI konfiguraci (`.github/workflows`, `.forgejo/workflows`, `.gitea/workflows`, `.gitlab-ci.yml`, `.woodpecker*`, `.circleci`, `Jenkinsfile`, `.travis.yml`…), ale v žádném z CI souborů není příkaz, který testy spouští (`pytest`, `tox`, `npm test`, `cargo test`, `go test`, `make test`, `gradle`, `mvn` a podobně). CI soubory skládané z jiných (`uses: ./…`, `include:`, `extends:`) nebo nečitelné se nehádají.

Testy spouštěné nepřímo se dohledají v souborech task runnerů – jen jejich čtením, nic se nespouští:

- `make cíl` (i `$(MAKE)`, `-C adresář`, `-f soubor`, výchozí cíl, závislosti cíle a `include`) – cíl v Makefile,
- `npm run skript`, `npm test`, `pnpm`/`yarn`/`bun` `skript` (i `pre`/`post` skripty) – `scripts` v `package.json`,
- `just recept` (i výchozí recept, závislosti a `alias`) – `justfile`.

Vede-li volání (přímo nebo přes další cíle) k příkazu s testy, CI testy spouští. `tox` a `nox` se počítají jako spouštění testů přímo i v cíli nebo skriptu. Hloubka zanoření (6), počet kroků (300) i velikost souboru (256 kB) jsou omezené, řádek delší než 4096 znaků (i spojený z pokračování `\`) se nečte; když CI spouští runner z podsložky (`working-directory`), zkusí se soubory runneru do hloubky 3. Makefile s testy nestačí: CI musí cíl s testy opravdu volat.

## Proč to vadí

Testy, které CI nespouští, časem přestanou procházet a nikdo si toho nevšimne. Zelený odznak v repu pak jen tvrdí, že je vše v pořádku.

## Postup

1. Přidej krok s testy do CI konfigurace (např. `pytest`, `npm test`).
2. Používáš-li vlastní skript nebo nástroj, který tento nález nepozná, dej nález do allowlistu.
3. Ověř, že CI opravdu běží a je zelená (kontrola `forge-ci-failing`).
