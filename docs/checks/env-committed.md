# env-committed – Commitnutý citlivý soubor

**Kategorie:** Bezpečnost · **Severity:** HIGH (historie shellu MEDIUM, databáze a dumpy MEDIUM/LOW) · **Automatická oprava:** ano

## Co kontrola hledá

Hledá ve verzovaných souborech v každém repu, veřejném i privátním:

- `.env`, `.env.*` (kromě `.env.example`/`.sample`/`.template`);
- privátní klíče a úložiště klíčů: `*.pem`, `*.key` (kromě veřejných částí jako `ca.pem`, `fullchain.pem`), `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.kdbx`, `*.ovpn`, `id_rsa`, `id_ed25519` a podobné;
- přihlašovací údaje: `credentials.json`, `credentials` (i `.aws/credentials`), `.netrc`, `.pgpass`, `.pypirc`, `.git-credentials`, `.htpasswd`, `secrets.yml`, `service-account.json`, `terraform.tfvars`;
- `.npmrc` jen s tokenem (`_authToken`, `_auth`, `_password`; odkaz na proměnnou `${NPM_TOKEN}` nevadí), `.docker/config.json` jen s položkou `auth` nebo `identitytoken`;
- stav Terraformu (`*.tfstate`, `*.tfstate.backup`), kubeconfig (`kubeconfig`, `*.kubeconfig`, `.kube/config`) a konfigurace WireGuardu (soubor `*.conf` se sekcí `[Interface]` a `PrivateKey`);
- historii shellu (`.bash_history`, `.zsh_history`) – MEDIUM;
- databáze a dumpy: `*.sqlite`, `*.sqlite3`, `*.db`, `*.dump` od 64 kB (MEDIUM) a `*.sql` od 1 MB (LOW). Menší soubory, `Thumbs.db` a soubory ve složkách `migrations/` nebo `schema/` se nehlásí – obvykle jde o schéma nebo prázdnou databázi.

## Proč to vadí

Tyto soubory téměř vždy obsahují hesla, tokeny nebo privátní klíče. Stav Terraformu a kubeconfig mají tajemství v čistém textu vždy, i v privátním repu – stačí jeden klon, záloha nebo změna viditelnosti. Historie shellu bývá plná hesel zadaných na příkazové řádce, dumpy databází obsahují osobní údaje uživatelů. Verzování je rozšíří všude, kam repo putuje.

## Co udělá léčba

1. V nové větvi přestane soubor verzovat (`git rm --cached`) a přidá ho do `.gitignore`.
2. Soubor na disku zůstane; po lokálním merge nebo synchronizaci ho repo-doctor obnoví ze stejného commitu.

## Co zbývá na tobě

1. Hesla a klíče ze souboru považuj za prozrazená a vyměň je u poskytovatele.
2. Chceš-li je dostat i z historie, viz `explain secrets-history` (přepis historie repo-doctor nedělá).

## Postup

1. Oprava (`f`) přidá soubory do `.gitignore` a odebere je z gitu (`git rm --cached`) – na disku zůstanou. U jednoznačných typů (`*.tfstate`, `*.tfstate.backup`, `*.kdbx`, `*.pfx`, `*.p12`, `*.jks`, `*.keystore`, `.git-credentials`, `.pypirc`, `.netrc`, `.pgpass`, historie shellu) přidá obecný vzor, aby se další takový soubor nedostal do gitu; ostatní soubory přidá jejich cestou.
   Pozor: commit, který soubor přestává verzovat, ho při merge, `git pull` nebo checkoutu opravné větve z disku smaže. Lokální merge (`L` na stránce Odeslání oprav) a Synchronizace v repo-doctoru (i MCP `sync_ff`) takový soubor hned po fast-forwardu vrátí z původního commitu – jako neverzovaný, ignorovaný, s právy jen pro vlastníka – a dialog ho předem vyjmenuje. Po merge jinými nástroji ho obnov sám: `git show <commit před opravou>:.env > .env` (přesný příkaz je v popisu commitu i PR).
2. Tajemství z nich považuj za prozrazená a rotuj je.
3. Pro odstranění z historie postupuj jako u `secrets-history`.
4. Stav Terraformu patří do vzdáleného backendu (S3, GCS, Terraform Cloud…), ne do gitu.
