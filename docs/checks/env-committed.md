# env-committed – Commitnutý citlivý soubor

**Kategorie:** Bezpečnost · **Severity:** HIGH (historie shellu MEDIUM, databáze a dumpy MEDIUM/LOW, `.env` a `*.tfvars` jen se zástupnými hodnotami LOW, ladicí keystore Androidu LOW) · **Automatická oprava:** ano

## Co kontrola hledá

Hledá ve verzovaných souborech v každém repu, veřejném i privátním:

- `.env`, `.env.*` (kromě `.env.example`/`.sample`/`.template`);
- privátní klíče a úložiště klíčů: `*.pem`, `*.key` (kromě veřejných částí jako `ca.pem`, `fullchain.pem`), `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.kdbx`, `*.ovpn`, `id_rsa`, `id_ed25519` a podobné. Výjimkou je ladicí keystore Androidu – přesně `debug.keystore` vedle `build.gradle`/`build.gradle.kts` modulu nebo ve složce `.android`: Android Gradle plugin ho generuje s veřejně známým heslem `android` (alias `androiddebugkey`), takže nic netají a hlásí se jen jako LOW, pravděpodobný (nepodepisuj jím vydání). Keystore s jiným názvem (`release.keystore`, `Debug.keystore`, `my-debug.keystore`) nebo jinde je podpisový klíč a zůstává HIGH;
- přihlašovací údaje: `credentials.json`, `credentials` (i `.aws/credentials`), `.netrc`, `.pgpass`, `.pypirc`, `.git-credentials`, `.htpasswd`, `secrets.yml`, `service-account.json`, `terraform.tfvars`;
- `.npmrc` jen s tokenem (`_authToken`, `_auth`, `_password`; odkaz na proměnnou `${NPM_TOKEN}` nevadí), `.docker/config.json` jen s položkou `auth` nebo `identitytoken`;
- stav Terraformu (`*.tfstate`, `*.tfstate.backup`), kubeconfig (`kubeconfig`, `kubeconfig.yaml`, `kubeconfig.yml`, `*.kubeconfig`, `*.kubeconfig.yaml`, `*.kubeconfig.yml`, `.kube/config`; podle názvu, obsah se neposuzuje) a konfigurace WireGuardu (soubor `*.conf` se sekcí `[Interface]` a `PrivateKey`);
- historii shellu (`.bash_history`, `.zsh_history`) – MEDIUM;
- databáze a dumpy: `*.sqlite`, `*.sqlite3`, `*.db`, `*.dump` od 64 kB (MEDIUM) a `*.sql` od 1 MB (LOW). Menší soubory, `Thumbs.db` a soubory ve složkách `migrations/` nebo `schema/` se nehlásí – obvykle jde o schéma nebo prázdnou databázi.

U `.env`, `.env.*`, `*.env` a `terraform.tfvars` rozhoduje i obsah (#252); soubor nad `limits.max_file_kb` nebo binární se posuzuje jen podle názvu (HIGH, jistý):

- najde-li v něm tajemství skener ze `secrets-tree` (stejná pravidla i entropie), je nález HIGH se stejnou jistotou jako u `secrets-tree` (v testech a příkladech o stupeň nižší);
- hodnota pod klíčem jako `PASSWORD`, `SECRET`, `TOKEN`, `API_KEY`, `client_secret`, i slepeným (`DBPASSWORD`, `GITHUBTOKEN`, `MYSQLPWD`) nebo končícím na `_KEY` (`LICENSE_KEY`; ne datové klíče jako `PRIMARY_KEY`, `SORT_KEY`), heslo v URL (vše mezi `://` a posledním `@`, i s `/`, `@` nebo `:`; nevinné je jen prázdné, výchozí vývojové, celé zástupné nebo odkaz na proměnnou), náhodný uživatel (token) v URL nebo dlouhá náhodná hodnota pod jiným klíčem → HIGH, **pravděpodobný**. Pod klíčem, jehož poslední slovo je heslo (`DB_PASSWORD`, `PIN`, `API_KEY`, `DBPASSWORD`), je tajemstvím i malé číslo (`DB_PASSWORD=1234`, `PIN=4821`); kde tajné slovo jen upřesňuje jiný údaj (`PASSWORD_MIN_LENGTH`, `TOKEN_TTL`, `PIN_LENGTH`), číslo nevadí. Krátká víceznačná slova (`pass`, `auth`, `salt`, `pin`) platí jen jako celé slovo, takže `BYPASS_CACHE`, `COMPASS_MODE`, `AUTHOR`, `PING` ani `SPINNER` tajemství nejsou; `TOKENIZER` je nastavení, ne token, a samotné `PWD`/`OLDPWD` je pracovní složka shellu (`DB_PWD` heslo je);
- jen prázdné, zástupné (celá hodnota: `<project_id_here>`, `{{ token }}`, `xxxx`, `changeme`, `your-…-here`; `changeme-<token>` zástupné není), odkazy na proměnnou (`$VAR`, `${VAR}`, `$(…)`, `${VAR:-výchozí}` jen s nevinnou výchozí hodnotou), logické a nulové (`true`, `false`, `none`, `null`) či malé číselné hodnoty pod klíčem, který heslo není, krátká slova a výchozí vývojová hesla (`postgres`) → **LOW, odhad**: současný obsah nic neprozrazuje, jen do gitu nepatří (dřívější verze souboru v historii ale skutečná tajemství mít mohla). Do pásma HIGH repo nesrazí.

Privátní klíče, stav Terraformu, kubeconfig a další soubory citlivé už svou podstatou se hlásí vždy jako HIGH, jistý – obsah se u nich neposuzuje. Otisk nálezu (allowlist) se změnou závažnosti ani jistoty nemění.

## Proč to vadí

Tyto soubory téměř vždy obsahují hesla, tokeny nebo privátní klíče. Stav Terraformu a kubeconfig mají tajemství v čistém textu vždy, i v privátním repu – stačí jeden klon, záloha nebo změna viditelnosti. Historie shellu bývá plná hesel zadaných na příkazové řádce, dumpy databází obsahují osobní údaje uživatelů. Verzování je rozšíří všude, kam repo putuje.

## Co udělá léčba

1. V nové větvi přestane soubor verzovat (`git rm --cached`) a přidá ho do `.gitignore`.
2. Soubor na disku zůstane; po lokálním merge nebo synchronizaci ho repo-doctor obnoví ze stejného commitu.

## Co zbývá na tobě

1. Hesla a klíče ze souboru považuj za prozrazená a vyměň je u poskytovatele.
2. Chceš-li je dostat i z historie, viz `explain secrets-history` (přepis historie repo-doctor nedělá).

## Co zbývá na tobě u odhadu

1. Současný obsah vypadá neškodně, ale pokud soubor někdy obsahoval skutečné hodnoty, zůstávají v historii – rotuj je. V historii je hledá kontrola `secrets-history` (`explain secrets-history`).
2. Do souboru nepiš skutečná tajemství; patří do proměnných prostředí, správce hesel nebo souboru mimo repo.

## Postup

1. Oprava (`f`) přidá soubory do `.gitignore` a odebere je z gitu (`git rm --cached`) – na disku zůstanou. U jednoznačných typů (`*.tfstate`, `*.tfstate.backup`, `*.kdbx`, `*.pfx`, `*.p12`, `*.jks`, `*.keystore`, `.git-credentials`, `.pypirc`, `.netrc`, `.pgpass`, historie shellu) přidá obecný vzor, aby se další takový soubor nedostal do gitu; ostatní soubory přidá jejich cestou.
   Pozor: commit, který soubor přestává verzovat, ho při merge, `git pull` nebo checkoutu opravné větve z disku smaže. Lokální merge (`L` na stránce Odeslání oprav) a Synchronizace v repo-doctoru (i MCP `sync_ff`) takový soubor hned po fast-forwardu vrátí z původního commitu – jako neverzovaný, ignorovaný, s právy jen pro vlastníka – a dialog ho předem vyjmenuje. Po merge jinými nástroji ho obnov sám: `git show <commit před opravou>:.env > .env` (přesný příkaz je v popisu commitu i PR).
2. Tajemství z nich považuj za prozrazená a rotuj je.
3. Pro odstranění z historie postupuj jako u `secrets-history`.
4. Stav Terraformu patří do vzdáleného backendu (S3, GCS, Terraform Cloud…), ne do gitu.
