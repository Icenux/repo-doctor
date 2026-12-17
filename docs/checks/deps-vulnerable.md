# deps-vulnerable – Zranitelné závislosti

**Kategorie:** Bezpečnost · **Severity:** HIGH (podle závažnosti z OSV) · **Automatická oprava:** ano (`uv.lock`, `package-lock.json`)

## Co kontrola hledá

Parsuje lockfily (`uv.lock`, `poetry.lock`, `requirements*.txt`, `*-requirements.txt` a soubory ve složce `requirements/` s `==`, `pyproject.toml` s pinem, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `Pipfile.lock`, `pdm.lock`, `Cargo.lock`, `go.sum`, `composer.lock`, `Gemfile.lock`, `packages.lock.json` (NuGet), `pubspec.lock`, `gradle.lockfile`, `gradle/libs.versions.toml` – i s verzí zapsanou tabulkou `{ strictly = "…" }`, `require` nebo `prefer`, v knihovně i ve `[versions]` – a `pom.xml` s pevnou verzí – i přes `${vlastnost}` z `<properties>`) a akce GitHub Actions z workflow (`.github/workflows/`, `.forgejo/workflows/`, `.gitea/workflows/` – verze podle tagu `@v4.1.0`, nebo komentáře `@<sha> # v4.1.0`) a dávkově se ptá **OSV.dev** (`/v1/querybatch`, bez klíče). Ekosystémy v OSV: PyPI, npm, crates.io, Go, Packagist, Maven, RubyGems, NuGet a Pub. Záznamy o škodlivých balíčcích (`MAL-…`) jsou vždy HIGH, i když OSV uvádí nižší závažnost nebo podrobnosti nejdou stáhnout. Balíčky z gitu, lokálních cest a větví (`dev-main`) se neověřují. Závažnost bere z databáze (GHSA: CRITICAL/HIGH → HIGH, MODERATE → MED, LOW → LOW). U akcí OSV verze neporovnává, takže repo-doctor rozsahy zasažených verzí vyhodnotí sám: tag řady (`@v45`) ukazuje na její poslední verzi a hlásí se jen tehdy, když oprava v téže řadě nevyšla (případ `tj-actions/changed-files`). Opravená verze se u Mavenu porovnává podle pravidel Mavenu, takže ji repo-doctor najde i u verzí s kvalifikátorem (`31.0-jre`, `5.3.0.RELEASE`, `2.0-rc1`). V offline režimu je přeskočena. Výsledky se cachují.

Zpráva nálezu říká, jestli je zranitelný balíček **přímá nebo tranzitivní** závislost a jestli je **běhová nebo jen vývojová** (např. `qs 6.9.0 (npm, tranzitivní, běhová): GHSA-…`); totéž je v datech nálezu (`relation`: `direct` / `transitive` / `unknown`, `scope`: `runtime` / `dev` / `unknown`, `osv_severity`). Kde to lockfile ani manifest neříká, stojí tam „nezjištěno“ – repo-doctor nehádá:

- **přímá / tranzitivní** – přímé jsou závislosti z manifestu (`package.json`, `pyproject.toml`, `Pipfile`, `composer.json`, `Cargo.toml`, `go.mod` bez `// indirect`, `Gemfile.lock`, `pubspec.lock`, `packages.lock.json`). Ostatní balíčky téhož ekosystému jsou tranzitivní, stejně jako balíček v `package-lock.json` vnořený v `node_modules` jiného balíčku (i když se jmenuje jako přímá závislost). Bez manifestu, a u Mavenu a Gradlu vždy (`build.gradle` se nečte), je to nezjištěno.
- **běhová / vývojová** – `package-lock.json` (příznak `dev`; `devOptional` se bere jako běhová), `uv.lock` (průchod grafem: co vede z `dependencies` a extras projektu, je běhové, co jen z `dev-dependencies`, vývojové), `poetry.lock` a `pdm.lock` (`groups`, starší `category`), `Pipfile.lock` (`default` / `develop`), `composer.lock` (`packages` / `packages-dev`) a `pubspec.lock` (`direct main` / `direct dev`). U přímé závislosti bez údaje z lockfilu rozhodne manifest (`devDependencies`, `dependency-groups`, `requirements-dev.txt`). Balíček, který je v jednom lockfilu vývojový a v jiném běhový, je běhový.

Zranitelnost **jen vývojové** závislosti má závažnost **o stupeň nižší** než v OSV (HIGH → MED, MED → LOW; přímá i tranzitivní stejně) a zpráva to připíše („závažnost o stupeň nižší (HIGH v OSV)“) – do produkce se nedostane. Tranzitivní běhová závislost a závislost s nezjištěným použitím si závažnost z OSV nechávají: díra v knihovně, která běží v produkci, je zneužitelná stejně, ať přišla přímo, nebo přes jiný balíček. Škodlivé balíčky (`MAL-…`) zůstávají vždy HIGH, i když jsou vývojové. Akce GitHub Actions se takto nedělí.

## Automatická oprava

V léčbě (`f`) repo-doctor přepíše zranitelnou závislost v lockfilu na **nejnižší opravenou verzi** (podle OSV) a výsledek uloží do nové větve. Nepotřebuješ `uv`, `npm` ani žádný další program: verzi, odkaz a kontrolní součet bere sám z PyPI a npm registru a lockfile upraví čistě v Pythonu. Podporuje `uv.lock` a `package-lock.json` (lockfileVersion 3).

Přepis je záměrně opatrný, mění jen verzi jednoho balíčku. Nabídka se **neobjeví** (a zůstává ruční postup níže), když by bylo potřeba znovu řešit strom závislostí: nová verze má jiné závislosti, jiný balíček její verzi zakazuje (např. `idna<3.5`), balíček nepochází z veřejného registru, lockfile má neobvyklé formátování nebo omezení prostředí, nebo opravená verze mění instalační skripty. U `uv.lock` se navíc výstup ověřuje proti staré verzi téhož balíčku, takže se nezapíše nic, co neumíme přesně zreprodukovat. Po mergi spusť testy projektu. `Cargo.lock`, `go.sum`, `yarn.lock`, `pnpm-lock.yaml` a `poetry.lock` zatím ručně.

## Proč to vadí

Známé zranitelnosti mají veřejné exploity; aktualizace bývá nejlevnější obrana.

## Co udělá léčba

1. V `uv.lock` a `package-lock.json` zvedne zranitelné balíčky na nejbližší opravenou verzi podle metadat registru (bez spouštění `uv` nebo `npm`).

## Co zbývá na tobě

1. Ostatní ekosystémy a balíčky, které léčba nezvedne (opravená verze nevyhovuje rozsahu v manifestu), aktualizuj ručně podle postupu.
2. Po merge spusť testy – nová verze může měnit chování.

## Postup

1. Podívej se na ID zranitelnosti (GHSA/CVE/PYSEC) a zjisti opravenou verzi.
2. Aktualizuj závislost. U `uv.lock` a `package-lock.json` to udělá léčba (`f`), u ostatních a tam, kde léčba nepomůže, ručně (`uv lock --upgrade-package X`, `npm update X`, `cargo update -p X`, `go get X@latest`, `composer update X`, `bundle update X`, `dotnet add package X`, `dart pub upgrade X`, v Gradlu/Mavenu nová verze v `libs.versions.toml` / `pom.xml` a `./gradlew dependencies --write-locks`).
3. U akce ve workflow přejdi na opravenou verzi a připni ji na commit SHA (viz `ci-security`); kompromitovanou akci odeber a zkontroluj logy běhů, jestli neprozradily tajemství – pak je vyměň.
4. Pokud aktualizace nejde, zvaž dopad a přidej nález do allowlistu s důvodem.
