# secrets-tree – Tajemství v aktuálních souborech

**Kategorie:** Bezpečnost · **Severity:** HIGH · **Automatická oprava:** ne

## Co kontrola hledá

Prochází sledované i nesledované (neignorované) soubory a hledá API klíče a tokeny (AWS, GitHub, GitLab, Slack včetně `xapp-`, OpenAI, Anthropic, Stripe, Google API, Azure storage a connection string, DigitalOcean, npm, PyPI, Discord, Telegram, SendGrid, Twilio, Mailgun, Tailscale, Hugging Face), privátní SSH/PGP klíče, klíče servisních účtů Google Cloud (JSON), privátní klíče age, JWT, connection stringy s heslem, `_authToken`/`_auth` v `.npmrc`, přihlašovací údaje `auth` v konfiguraci Dockeru (`.docker/config.json`) a obecná tajemství s vysokou entropií. Vestavěná pravidla fungují bez dalších programů; pokud je nainstalovaný `gitleaks`, použije se jeho detekce a vestavěný skener k ní doplní pravidla, která gitleaks ve výchozí konfiguraci nemá: heslo v connection stringu (`postgres://uživatel:heslo@…`), `_authToken`/`_auth` v `.npmrc` a `auth` v konfiguraci Dockeru. Názvy pravidel gitleaks se překládají výslovnou tabulkou (jeho `github-pat` je klasický token `ghp_…`), neznámé pravidlo se ukáže pod svým názvem. Lockfily se přeskakují, stejně jako řádky označené `gitleaks:allow` nebo `repo-doctor:allow`. V testovacích fixturách (`fixtures/`, `testdata/`, `__snapshots__/`, `*.snap`) se hlásí jen tajemství s jednoznačným formátem (privátní klíč, tokeny s prefixem poskytovatele); obecná pravidla podle entropie, connection stringy, AWS secret key a JWT se tam vynechávají, protože jde většinou o testovací data. Jupyter notebooky (`.ipynb`) se prohledávají po buňkách – zdroj i textové výstupy, bez obrázků – a záznamy síťového provozu z prohlížeče (`.har`) podle hlaviček `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key` a cookies; obojí i s nainstalovaným `gitleaksem` a až do 16násobku limitu `max_file_kb`. Archivy a balíčky (`.zip`, `.tar.gz`, `.jar`, `.whl`…) skener nerozbaluje a textové soubory nad `limits.max_file_kb` nečte (`gitleaks` má limit v celých MB, proto se u něj zaokrouhlí nahoru); obojí ohlásí jako `scan-incomplete`, aby repo bez nálezů nevypadalo jako prověřené celé. Zjevně vymyšlené hodnoty (`abcdef…`, `123456…`, `9f8e7d6c5b4a`, zkrácené `abc...xyz`) se nehlásí ani u nálezů z `gitleaks`; jejich počet je v reportu (`Skryto jako zjevně vymyšlené hodnoty`) a filtr jde vypnout volbou `hide_fake_secrets = false` v `config.toml`. Volba mění jen nálezy z `gitleaks`: vestavěná pravidla takové hodnoty za tajemství nepovažují vůbec, stejně jako klíč Azurite níže. Skutečné slabé heslo jako `Company123456` se hlásí dál. Veřejně známý vývojový klíč emulátoru Azure Storage (Azurite) se nehlásí.

Jedno tajemství je jeden nález. Je-li stejné tajemství i v historii, nález má pole `in_history_since` (commit, od kterého v historii je) a `secrets-history` ho zvlášť nehlásí. Hlásí-li stejné tajemství na stejném řádku i jiná kontrola (`ENV`/`ARG` v Dockerfile u `docker-hygiene`, tajemství ve výchozí hodnotě proměnné Terraformu nebo heslo mimo vault u `iac-risks`, natvrdo zapsaný `SECRET_KEY` u `python-risks`), její zpráva je v poli `also_reported_by` a do počtu nálezů ani skóre se nepočítá podruhé. Otisky nálezů se nemění, existující záznamy v allowlistu platí dál.

## Proč to vadí

Tajemství ve verzovaném souboru se dostane do každého klonu, zálohy a forku. Jakmile je jednou commitnuté, zůstává v historii i po smazání.

## Postup

1. Klíč ihned zneplatni a vygeneruj nový – rotace je nutná vždy, i když repo není veřejné.
2. Přesuň hodnotu do proměnné prostředí, správce hesel (`pass`) nebo souboru mimo repo.
3. Soubor přidej do `.gitignore`; pokud už je commitnutý, řeš i kontrolu `secrets-history`.
4. Pokud jde o falešný poplach, přidej nález do allowlistu (`a` v kartě repa) s důvodem.
