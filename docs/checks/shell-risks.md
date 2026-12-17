# shell-risks – Rizikové vzory v shell skriptech

**Kategorie:** Bezpečnost · **Severity:** MED (některá pravidla LOW) · **Automatická oprava:** ne

## Co kontrola hledá

Čte `*.sh`, `*.bash` a soubory bez přípony, které začínají shebangem `sh`/`bash`/`zsh`/`dash`/`ksh` (např. `bin/install`, i `#!/usr/bin/env -S bash -e`), po řádcích (komentáře se přeskakují). Hledá: stažený skript puštěný rovnou v shellu (`curl … | sh`, `wget … | sudo bash`, `sh -c "$(curl …)"`, `bash <(curl …)`, `curl … | python3 -`, i přes řádky spojené zpětným lomítkem; text v uvozovkách za `echo` se nehodnotí, substituce `$( … )` a `` `…` `` v dvojitých uvozovkách ano), `chmod 777`, `rm -rf` s cestou začínající proměnnou (`rm -rf "$DIR"/*`) a `eval` s proměnnou (všechno MED). LOW: skript s aspoň 15 příkazovými řádky a shebangem `sh`/`bash`/`zsh`, který nemá `set -e`, `set -u` ani `set -o pipefail`. U vygenerovaných spouštěčů `gradlew` a `mvnw` (poznají se podle jména a hlavičky generátoru Gradle/Maven) se nehlásí chybějící `set -e` – projekt je nepíše, jen kopíruje z nástroje. Rizikové vzory (`curl … | sh`, `eval`, `chmod 777`, `rm -rf` s proměnnou) se v nich hledají dál: hlavičku generátoru do souboru dopíše kdokoli, takže nesmí schovat zbytek obsahu. Ručně psaný skript stejného jména se hodnotí normálně.

Každý nález nese pravidlo (`kind`, stejný název jako v klíči nálezu, např. `pipe-to-shell`); podle něj se stejné nálezy na kartě repa a v reportu seskupují do jednoho řádku, různá pravidla zůstávají zvlášť.

## Proč to vadí

Skript puštěný přímo z internetu spustí cokoli, co server zrovna vrátí. Prázdná proměnná v `rm -rf "$DIR"/*` smaže od kořene. Bez `set -e` skript po chybě pokračuje a může zničit data.

## Postup

1. Stažený skript si nejdřív ulož, zkontroluj a ověř kontrolní součet.
2. Používej `rm -rf "${DIR:?}"/*` (skončí chybou, když je proměnná prázdná).
3. Na začátek skriptu dej `set -euo pipefail`.
