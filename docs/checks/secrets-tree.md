# secrets-tree – Tajemství v aktuálních souborech

**Kategorie:** Bezpečnost · **Severity:** HIGH · **Automatická oprava:** ne

## Co kontrola hledá

Prochází sledované i nesledované (neignorované) soubory a hledá API klíče a tokeny (AWS, GitHub, GitLab, Slack včetně `xapp-`, OpenAI, Anthropic, Stripe, Google API, Azure storage a connection string, DigitalOcean, npm, PyPI, Discord, Telegram, SendGrid, Twilio, Mailgun, Tailscale, Hugging Face), privátní SSH/PGP klíče, klíče servisních účtů Google Cloud (JSON), privátní klíče age, JWT, connection stringy s heslem, `_authToken`/`_auth` v `.npmrc`, přihlašovací údaje `auth` v konfiguraci Dockeru (`.docker/config.json`) a obecná tajemství s vysokou entropií. Vestavěná pravidla fungují bez dalších programů; pokud je nainstalovaný `gitleaks`, použije se jeho detekce. Lockfily a testovací fixtury (`fixtures/`, `testdata/`, `__snapshots__/`) se přeskakují, stejně jako řádky označené `gitleaks:allow` nebo `repo-doctor:allow`. Zjevně vymyšlené hodnoty (`abcdef…`, `123456…`, `9f8e7d6c5b4a`, zkrácené `abc...xyz`) se nehlásí ani u nálezů z `gitleaks`; jejich počet je v reportu (`Skryto jako zjevně vymyšlené hodnoty`) a filtr jde vypnout volbou `hide_fake_secrets = false` v `config.toml`. Skutečné slabé heslo jako `Company123456` se hlásí dál. Veřejně známý vývojový klíč emulátoru Azure Storage (Azurite) se nehlásí.

## Proč to vadí

Tajemství ve verzovaném souboru se dostane do každého klonu, zálohy a forku. Jakmile je jednou commitnuté, zůstává v historii i po smazání.

## Postup

1. Klíč ihned zneplatni a vygeneruj nový – rotace je nutná vždy, i když repo není veřejné.
2. Přesuň hodnotu do proměnné prostředí, správce hesel (`pass`) nebo souboru mimo repo.
3. Soubor přidej do `.gitignore`; pokud už je commitnutý, řeš i kontrolu `secrets-history`.
4. Pokud jde o falešný poplach, přidej nález do allowlistu (`a` v kartě repa) s důvodem.
