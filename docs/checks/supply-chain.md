# supply-chain – Rizika dodavatelského řetězce

**Kategorie:** Bezpečnost · **Severity:** MED (`requirements` bez hashů LOW) · **Automatická oprava:** ne

## Co kontrola hledá

Cesty, kudy se do projektu může dostat cizí kód při instalaci nebo sestavení. Soubory se jen čtou (text, JSON, TOML), nic se nespouští ani nestahuje. Prochází soubory do hloubky 3 mimo `fixtures/`, `testdata/`, `node_modules/` a `vendor/`. Za soubor požadavků pipu se bere `requirements*.txt` / `.in`, `*-requirements.txt`, `*_requirements.txt` i cokoli ve složce `requirements/` (`requirements/base.txt`).

- **Dependency confusion:**
  - `--extra-index-url` v `requirements*.txt` / `requirements*.in` a `extra-index-url` v `pip.conf` / `pip.ini` – pip vybírá z obou indexů vyšší verzi, takže stejnojmenný balíček na veřejném PyPI přebije privátní.
  - `index-strategy = "unsafe-…"` u uv v `pyproject.toml`.
  - neskopované balíčky (`interni`, ne `@firma/interni`) z privátního registru nastaveného v `.npmrc` – stejný název na veřejném npm může instalaci převzít.
- **Podvržený lockfile:**
  - `resolved` v `package-lock.json`, `npm-shrinkwrap.json` nebo `yarn.lock` vede na server, který není oficiální registr (`registry.npmjs.org`, `registry.yarnpkg.com`) ani registr z `.npmrc` / `.yarnrc(.yml)` / `bunfig.toml`;
  - balíček v `package-lock.json` (verze 2 a 3 v `packages`, verze 1 ve stromu `dependencies`) nebo v `yarn.lock` bez `integrity` – obsah se při instalaci neověří. Starší `yarn.lock` s kontrolním součtem jen v URL (`…tgz#<sha1>`) se nehlásí, yarn ho ověřuje;
  - `uv.lock` s indexem, který `pyproject.toml` neuvádí.

  Závislosti z gitu (`git+…`, tarbally z GitHubu, GitLabu a Bitbucketu) a lokální cesty se tu nehodnotí, hlídá je `deps-unpinned`.
- **Registr přes `http://`** – v `requirements`, `pip.conf`, `pyproject.toml` (`url = "http://…"`), `.npmrc`, `.yarnrc.yml`, `uv.lock` i v `resolved` lockfilu. `localhost` a `127.0.0.1` (lokální registr) se nehlásí.
- **`requirements*.txt` bez hashů** – soubor připíná verze (`==`), ale nikde nemá `--hash` – LOW.
- **Commitnutá spustitelná binárka** – `.jar`, `.war`, `.so`, `.dll`, `.exe`, `.dylib`, `.msi`. Gradle a Maven wrapper (`gradle/wrapper/gradle-wrapper.jar`, `.mvn/wrapper/maven-wrapper.jar`, v kořeni i v podsložce monorepa, vždy jen na tomto místě a jen když je ve stejné složce v gitu i jeho nastavení `gradle-wrapper.properties`, resp. `maven-wrapper.properties`, které generátor zapisuje vedle jaru – `libs/gradle-wrapper.jar` nebo jar bez nastavení vedle se hlásí, i v kořeni) a soubory ve složkách s testovacími daty (`test`, `tests`, `fixtures`, `testdata`, `examples` …) se nehlásí.
- **`curl … | sh` při sestavení** – v receptech `Makefile` / `*.mk` (i rozdělených zpětným lomítkem na víc řádků) a ve `scripts` v `package.json`; počítají se i `sh -c "$(curl …)"`, `bash <(curl …)` a `curl … | python3 -`. Ve workflow CI to hlásí `ci-security`, v Dockerfile `docker-hygiene`, ve skriptech `*.sh` `shell-risks`.

Škodlivé balíčky z OSV.dev (záznamy `MAL-…`) hlásí `deps-vulnerable`, vždy jako HIGH.

## Proč to vadí

Útočník nemusí prolomit tvůj kód – stačí mu podstrčit balíček. Při dependency confusion nahraje na veřejný registr balíček se jménem tvého interního a vyšší verzí a instalace ho vezme sama. Úprava `resolved` v lockfilu v pull requestu je skoro neviditelná a bez `integrity` ani hashů se podvržený obsah nepozná. Přes `http://` může balíček podvrhnout kdokoli na cestě. Binárka v repu se nedá zkontrolovat a `curl | sh` spustí, co zrovna leží na serveru.

## Postup

1. **pip:** místo `--extra-index-url` používej jeden index, který zrcadlí i veřejné PyPI, nebo uv s výchozí strategií `first-index` a balíčky přiřazené indexu (`[tool.uv.sources] interni = { index = "firma" }`).
2. **npm:** interní balíčky přejmenuj na skopované (`@firma/…`) a scope přiřaď registru v `.npmrc` (`@firma:registry=https://…`). Na veřejném npm si scope zaregistruj, aby ho nikdo nezabral.
3. **Lockfile:** u nečekaného `resolved` lockfile smaž a vygeneruj znovu z oficiálního registru (`npm install`); v CI instaluj přes `npm ci`, které `integrity` ověřuje.
4. **Hashe:** `pip-compile --generate-hashes` (nebo `uv pip compile --generate-hashes`) a instalace přes `pip install --require-hashes -r requirements.txt`.
5. **http://:** přepni registr na `https://`.
6. **Binárky:** stahuj je při sestavení z ověřeného zdroje s kontrolním součtem nebo je sestav ze zdrojů; nepatří-li do repa, smaž je z historie (`git filter-repo`).
7. **Jar wrapperu:** repo-doctor jar Gradle wrapperu podle kontrolního součtu neověřuje – oficiální součty jsou jen na webu Gradle a s aplikací se nedodávají. Ověř ho ručně: `sha256sum gradle/wrapper/gradle-wrapper.jar` a porovnej se součtem pro svou verzi na stránce Gradle Distribution and Wrapper JAR Checksum Reference, nebo jar vygeneruj znovu z ověřené instalace Gradle (`gradle wrapper`). V CI to hlídá akce `gradle/actions/wrapper-validation`. U Maven wrapperu stáhni jar znovu (`mvn wrapper:wrapper`) a nastav `wrapperSha256Sum` v `maven-wrapper.properties`.
8. **`curl | sh`:** stáhni skript do souboru, ověř `sha256sum -c` a teprve pak spusť, nebo použij balíček ze správce balíčků.
