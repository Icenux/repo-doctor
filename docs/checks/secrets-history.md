# secrets-history – Tajemství v historii commitů

**Kategorie:** Bezpečnost · **Severity:** HIGH · **Automatická oprava:** ne

## Co kontrola hledá

Projde celou historii (`git log --all -p`) a skenuje přidané řádky stejnými pravidly jako `secrets-tree` (včetně notebooků a záznamů HAR). Nález ukazuje commit, který tajemství přidal. Jistota nálezu (jistý / pravděpodobný / odhad) a označení „(vypadá jako ukázka)“ se řídí stejnými pravidly jako u `secrets-tree`. Kromě větví a tagů prohledá i místa, kam se tajemství snadno dostane a odkud se nedostane pryč samo:

- **zprávy commitů a anotace tagů**,
- **všechny stashe** (`stash@{0}`, `stash@{1}`…) včetně změn v pracovním stromu, indexu a nesledovaných souborů uložených přes `git stash -u`, i poslední stash po vyčištění reflogu (`refs/stash`),
- **commity mimo větve**: v reflogu (po `commit --amend`, `reset`, smazané větvi) i úplně nedosažitelné (`git fsck --unreachable`) včetně jejich zpráv a zahozených stashí. Push je na hosting neodnese, ale zůstávají v `.git` a v zálohách celé složky.

Stashe, reflog a nedosažitelné commity se týkají jen lokálního klonu; u kopie repa jen z hostingu se neprohledávají. Vestavěný skener projde všechno vždy, takže jeho pravidla platí s `gitleaksem` i bez něj stejně. Nainstalovaný `gitleaks` projde navíc větve a tagy a přidá jen nálezy, které vestavěný skener nemá (stejně jako u `secrets-tree`); stash se i s ním hlásí jako stash, ne jako commit z větve. Značka `repo-doctor:allow` platí i pro nálezy gitleaksu v historii: řádek se přečte z commitu, ve kterém ho gitleaks našel. Oba skenery mají jeden společný časový limit `limits.history_timeout_s`: `gitleaks` smí spotřebovat nejvýš polovinu, vestavěný skener dostane zbytek (aspoň druhou polovinu a k ní čas, který `gitleaks` nevyužil). Když některý nestihne, přidá se jediný nález `scan-incomplete`, ve kterém je, který skener nedoběhl. PR refy na hostingu (`refs/pull/*`, `refs/merge-requests/*`) se nestahují; prohledají se jen tehdy, když je v klonu už máš (`git fetch origin '+refs/pull/*:refs/remotes/origin/pr/*'`). U obřích repozitářů sken skončí po časovém limitu (`limits.history_timeout_s`) s nálezem `scan-incomplete`. Zjevně vymyšlené hodnoty se skrývají stejně jako u `secrets-tree` (volba `hide_fake_secrets`).

Tajemství, které je se stejným otiskem i v aktuálních souborech, hlásí jen `secrets-tree` – v jeho nálezu je pole `in_history_since` s commitem, který tajemství přidal. Jedno tajemství tak v reportu i ve skóre figuruje jednou. Allowlist platí dál: skryješ-li nález ve stromu, objeví se zase nález v historii.

Ověření, jestli token ještě platí (#258), je volitelné a ve výchozím stavu vypnuté. Spouští se jen výslovně pro jeden nález – klávesa `t` na kartě repa nebo `repo-doctor verify-token <repo> --finding <otisk>` – po náhledu, který jmenuje přesný host, a potvrzení s výchozí volbou „Zrušit“. Nikdy neběží při skenu, plánovaném skenu, v `guard` (pre-push) ani přes MCP server a v offline režimu se odmítne. Token opustí počítač jen směrem k oficiálnímu API poskytovatele podle svého formátu, jedním dotazem jen pro čtení „kdo jsem“: GitHub (`api.github.com/user`; instalační token GitHub App `ghs_`, i `GITHUB_TOKEN` z Actions, `/user` volat nesmí, a tak jde na `api.github.com/rate_limit` – odpověď má jen počty dotazů, žádná data repozitářů ani účtu, a „platí“ je jen s limitem přihlášeného tokenu, protože bez přihlášení odpoví také 200), GitLab (`gitlab.com/api/v4/personal_access_tokens/self`), npm (`registry.npmjs.org/-/whoami`), Slack (`slack.com/api/auth.test`), Hugging Face (`huggingface.co/api/whoami-v2`), DigitalOcean (`api.digitalocean.com/v2/account`) a Stripe (`api.stripe.com/v1/account`). Jen přes https, bez přesměrování, bez proxy z prostředí, s limitem 10 s a bez opakování. Token jde jen k poskytovateli, který ho mohl vydat. Token GitLabu (`glpat-`) jde na gitlab.com jen tehdy, když má repo remote na gitlab.com (porovnává se celý host, `gitlab.com.evil.example` ani `notgitlab.com` se nepočítají), a na vlastní instanci jen tehdy, když ji máš v repo-doctoru nastavenou jako hosting typu gitlab s adresou přes https a remote repa je na stejném hostu. V ostatních případech (remote na jiném hostu, bez remote, remote nejde přečíst, remote na dvou instancích) se ověření odmítne: nic se neodešle a dialog má jen vysvětlení, bez tlačítka pro odeslání – token ověř ručně na své instanci. Token GitHubu jde na api.github.com, pokud repo nemá remote na GitHub Enterprise z konfigurace (hosting typu github mimo github.com); stejný formát tokenů vydává i GitHub Enterprise Server, takže s takovým remote se ověření odmítne. PyPI, AWS a ostatní druhy nemají dotaz jen pro čtení, který by token ověřil, a neověřují se. Hodnota tokenu se čte z pracovního stromu nebo commitu až při akci, je jen v paměti a nikam se nezapisuje; z odpovědi zůstane jen výsledek. Výsledek je opatrný: **platí** zvýší jistotu nálezu na jistou, **neplatí** je jen informace – nález nezmizí a závažnost se nesníží, protože odmítnutí může znamenat i rate-limit, omezení IP adres nebo token pro jinou instanci; chyba sítě, časový limit nebo nečekaná odpověď je **nejde ověřit**. Rotace je nutná v každém případě.

## Proč to vadí

Klíč zůstává v historii i po smazání souboru. Kdo repo naklonuje, klíč získá. Automaticky opravit to nejde – přepis historie je vždy tvoje rozhodnutí.

## Postup

1. Klíč ihned zneplatni a vygeneruj nový (rotace vždy).
2. Odstraň ho z historie: `git filter-repo --path config/prod.env --invert-paths` (nebo `--replace-text`). Ve zprávě commitu `--replace-message`. Ve stashi `git stash drop stash@{N}`; commity mimo větve odstraní `git reflog expire --expire=now --all && git gc --prune=now`.
3. Force push a dej vědět případným spolupracovníkům (musí naklonovat znovu).
4. Přidej soubor do `.gitignore` (oprava `gitignore-incomplete` / `env-committed` to připraví).

## Poznámka

Automaticky neopravitelné: přepis historie je vždy tvoje rozhodnutí.
