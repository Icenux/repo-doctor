# secrets-history – Tajemství v historii commitů

**Kategorie:** Bezpečnost · **Severity:** HIGH · **Automatická oprava:** ne

## Co kontrola hledá

Projde celou historii (`git log --all -p`) a skenuje přidané řádky stejnými pravidly jako `secrets-tree` (včetně notebooků a záznamů HAR). Nález ukazuje commit, který tajemství přidal. Jistota nálezu (jistý / pravděpodobný / odhad) a označení „(vypadá jako ukázka)“ se řídí stejnými pravidly jako u `secrets-tree`. Kromě větví a tagů prohledá i místa, kam se tajemství snadno dostane a odkud se nedostane pryč samo:

- **zprávy commitů a anotace tagů**,
- **všechny stashe** (`stash@{0}`, `stash@{1}`…) včetně změn v pracovním stromu, indexu a nesledovaných souborů uložených přes `git stash -u`,
- **commity mimo větve**: v reflogu (po `commit --amend`, `reset`, smazané větvi) i úplně nedosažitelné (`git fsck --unreachable`). Push je na hosting neodnese, ale zůstávají v `.git` a v zálohách celé složky.

Stashe, reflog a nedosažitelné commity se týkají jen lokálního klonu; u kopie repa jen z hostingu se neprohledávají. S nainstalovaným `gitleaksem` projde větve a tagy on, zbytek (zprávy, tagy, stashe, commity mimo větve) vestavěný skener; stash se tak i s `gitleaksem` hlásí jako stash, ne jako commit z větve. Pravidla, která gitleaks nemá (heslo v connection stringu, `.npmrc` s tokenem, `auth` Dockeru), se v historii větví s `gitleaksem` nehledají – znamenalo by to druhý průchod celou historií; v aktuálních souborech je doplní `secrets-tree`. PR refy na hostingu (`refs/pull/*`, `refs/merge-requests/*`) se nestahují; prohledají se jen tehdy, když je v klonu už máš (`git fetch origin '+refs/pull/*:refs/remotes/origin/pr/*'`). U obřích repozitářů sken skončí po časovém limitu (`limits.history_timeout_s`) s nálezem `scan-incomplete`. Zjevně vymyšlené hodnoty se skrývají stejně jako u `secrets-tree` (volba `hide_fake_secrets`).

Tajemství, které je se stejným otiskem i v aktuálních souborech, hlásí jen `secrets-tree` – v jeho nálezu je pole `in_history_since` s commitem, který tajemství přidal. Jedno tajemství tak v reportu i ve skóre figuruje jednou. Allowlist platí dál: skryješ-li nález ve stromu, objeví se zase nález v historii.

## Proč to vadí

Klíč zůstává v historii i po smazání souboru. Kdo repo naklonuje, klíč získá. Automaticky opravit to nejde – přepis historie je vždy tvoje rozhodnutí.

## Postup

1. Klíč ihned zneplatni a vygeneruj nový (rotace vždy).
2. Odstraň ho z historie: `git filter-repo --path config/prod.env --invert-paths` (nebo `--replace-text`). Ve zprávě commitu `--replace-message`. Ve stashi `git stash drop stash@{N}`; commity mimo větve odstraní `git reflog expire --expire=now --all && git gc --prune=now`.
3. Force push a dej vědět případným spolupracovníkům (musí naklonovat znovu).
4. Přidej soubor do `.gitignore` (oprava `gitignore-incomplete` / `env-committed` to připraví).

## Poznámka

Automaticky neopravitelné: přepis historie je vždy tvoje rozhodnutí.
