# Changelog

Formát podle [Keep a Changelog](https://keepachangelog.com/cs/1.1.0/), verze podle SemVer.

## [Nevydáno]

### Přidáno
- **Ignorovaná repa na Dashboardu (#299):** klávesa `i` (na Dashboardu i na kartě repa) repo ignoruje: řádek zešedne a v triáži se přesune do skupiny IGNOROVANÁ pod BEZ NÁLEZŮ. Jde jen o vzhled – repo se dál skenuje a nálezy ukazuje. Znovu `i` ignorování zruší. Seznam se ukládá do `[ui] ignored_repos`; vynechání ze skenu zůstává na `ignore_repos`.
- **Skryté nálezy na kartě repa (#301):** nálezy skryté allowlistem jsou na kartě ve sbalené skupině SKRYTÉ (ALLOWLIST) na konci seznamu, šedě a s důvodem skrytí v diagnóze. Klávesa `a` skrytý nález vrátí mezi nálezy (odebere ho z allowlistu) a skóre se přepočítá. U uloženého skenu ze starší verze se skryté nálezy ukážou po skenu repa (`r`).

### Opraveno
- **Sken repa (`r`) kontroluje vždy aktuální verzi (#300):** nejdřív stáhne novinky z remotu (`git fetch`) a data z API hostingů bere čerstvá místo z mezipaměti. Kopii repa jen na hostingu stáhne znovu před každou kontrolou, i v offline režimu (ten vypíná jen síťové kontroly – zranitelnosti a API hostingů, stažení repa ne). Starý commit se nikdy nevydává za aktuální stav: když kopii stáhnout nejde (hosting nedostupný, chybí přístup), repo se nekontroluje a karta i hláška řeknou proč. U lokálního klonu, který je po stažení novinek pozadu za remotem, nabídne `r` dohnání fast-forwardem (s náhledem, výchozí Zrušit) a pak repo zkontroluje znovu; když dohnat nejde (neuložené změny, rozdělená historie), řekne proč.
- **config.toml upravený mimo aplikaci:** běžící TUI změnu do dvou sekund načte (zkratky až po restartu) a neplatný soubor ohlásí, dosavadní nastavení zůstane. Dřív změnu nenačetla a při nejbližším uložení z aplikace (skrytí nálezu, ignorování repa, Nastavení) ji přepsala svou starou kopií.
- **`shell-risks` poznává `gradlew` z novějšího Gradle:** Gradle 9 píše do hlavičky `gradlew start up script for POSIX` (dřív `Gradle start up script`) a třídu `GradleWrapperMain` už nevolá, takže vygenerovaný spouštěč se hodnotil jako ručně psaný skript bez `set -e`. Rizikové vzory se v něm hledají dál.

## [0.5.0] – 2026-12-18

### Přidáno
- **MCP server vidí stejná data jako TUI a JSON report (#285):** nálezy v `repo_findings` a `search_findings` mají pravidlo (`kind`), cestu, řádek, commit a jeho datum, data kontroly a výsledek ověření tokenu, pokud ho uživatel v aplikaci spustil; `repo_findings` vrací i skupiny stejných nálezů s otisky. Nový nástroj `repo_card` ukáže kartu repa: rozpad skóre po závažnostech se stropy kontrol a HIGH odhady, CI, ochranu větve, alerty, otevřené PR, jazyky, velikost, závislosti, historii, údaje z hostingu a přeskočené kontroly. `repo_status` přidává tep za 30 dní, stav proti sledované větvi (napřed/pozadu) a stav opravné větve, obojí jen z místních refů bez fetch. `last_scan_summary` počítá repa bez tepu, nezkontrolovaná a s neúplným skenem, problémy hostingů a rozdíl proti předchozímu zaznamenanému skenu (rozdíl jen tehdy, když server vidí všechna repa ze skenu – historie má součty za všechna a u omezeného rozsahu by prozradila pohyb v repech mimo něj). `list_repos` filtruje i repa bez remote, jen na hostingu a s neúplným skenem. Nové nástroje `allowlist_entries` (skryté nálezy s druhem důvodu a statistikou hlučných kontrol) a `setup_overview` (sledované složky, hostingy bez tokenů, volitelné nástroje, nastavení MCP). Vše jen pro čtení, s maskovanými tajemstvími i e-maily a v rozsahu sledovaných složek. Ověření tokenu, PR a CI opravné větve a seznam vzdálených rep bez klonu MCP schválně nenabízí, protože potřebují token u poskytovatele nebo hostingu.
- **Skrytí náhledu na Dashboardu (#285):** klávesa `v` skryje náhled vybraného repa pod seznamem a seznam dostane jeho řádky; znovu `v` ho ukáže. Volba se uloží do `[ui] show_preview` (výchozí `true`), klávesa jde přemapovat v `[keys]` (`toggle_preview`) a je v liště kláves, nápovědě i příkazové paletě.

### Změněno
- **Výchozí limit skenu historie je 120 s (dřív 60 s, #285):** gitleaks a vestavěný skener si limit `limits.history_timeout_s` dělí, gitleaks smí nejvýš polovinu. S původními 60 s by gitleaks dostal jen 30 s a na pomalejším nebo vytíženém stroji by nález „Neúplný sken“ přibyl i u rep, která dřív prošla. S 120 s má gitleaks stejných 60 s jako dosud a vestavěný skener svých 60 s k tomu.
- **Dashboard místo Přehledu (#285):** první záložka se jmenuje Dashboard v obou jazycích – v liště záložek, drobečcích, nápovědě, příkazové paletě, popisech kláves (i v tabulkách README) a v hláškách, které obrazovku jmenují („Běží a čeká na Dashboardu“). Název aplikace vlevo v liště záložek zmizel na všech obrazovkách; uvolněné místo dostanou záložky, takže plné názvy se vejdou zhruba do 110 sloupců (dřív asi 125) a jen čísla zůstanou až pod 100 sloupci.
- **Viditelnost ve vlastním sloupci (#285):** sloupec HOSTING ukazuje jen hosting a veřejné / soukromé / neznámá je v samostatném sloupci VIDITELNOST (anglicky VISIBILITY), oba zarovnané pod nadpisy. V užším terminálu seznam schová nejdřív Aktivitu, pak Hosting a nakonec Viditelnost – veřejné repo mluví o riziku, hosting je vidět i v levém panelu.
- **Bez „bez tepu“ (#285):** nesrozumitelný počet „bez tepu N“ zmizel ze souhrnu na Dashboardu. Stáří posledního commitu dál ukazuje sloupec Aktivita (po `limits.no_pulse_days` dnech výstražnou barvou) a limit se v Nastavení jmenuje „neaktivní repo (dní bez commitu)“. Klíč `limits.no_pulse_days` i pole `no_pulse` v JSON reportu zůstávají beze změny.
- **Filtr ▲ HIGH sedí se skupinou HIGH (#285):** filtr závažnosti v levém panelu počítá a filtruje stejně jako skupiny – HIGH nález s jistotou odhad se počítá jako MED. Dřív filtr ▲ HIGH ukázal o repo víc než skupina HIGH. Takové repo má ve sloupci ▲ otazník (např. `1?`), stejně jako `▲?` na kartě repa, takže je vidět, proč je ve skupině MED.
- **Aktuální screenshot v README (#285):** obrázek Dashboardu v README je znovu vygenerovaný z ukázkových dat a ukazuje současný vzhled (záložka Dashboard bez názvu aplikace, barevný filtr, nové značky ve sloupci GIT). Starší obrázky ve `docs/screenshots/`, na které nic neodkazuje, jsou smazané. Ukázková data testů používají jako domovskou složku zástupného uživatele `user`, kterého kontrola osobních údajů bere jako neutrální, takže vlastní sken repa je už nehlásí.

### Opraveno
- **`forge-ci-failing` nebere běhy, které pouští sám GitHub (#285):** za poslední běh CI na větvi se bral i „Graph Update“ grafu závislostí (událost `dynamic`). Když spadl na chybě u GitHubu, repo svítilo jako „CI selhalo“, i když vlastní CI prošlo.
- **`deps-outdated` respektuje horní mez z `pyproject.toml` (#285):** verze za mezí, kterou si projekt zapsal sám (`balicek<2`), je odložená vědomě a jako zastaralá se nehlásí.
- **Test instalace na Archu má obraz připnutý na digest (#285).**
- **Vlastní repo podle vlastního skenu (#285):** sestavení vydání už nenechává token v `.git/config` (`persist-credentials: false`) a jeho obraz je připnutý na digest; test skrytých znaků Unicode je skládá z escape sekvencí, takže ve zdrojáku žádné nejsou; přibyl `SECURITY.md` s postupem soukromého nahlášení zranitelnosti; zámky závislostí jsou aktualizované (mj. sse-starlette 4, mypy 2.5, uvicorn 0.58).
- **Stav vůči remotu na Dashboardu a v Synchronizaci (#285):** sloupec GIT ukazoval jako `↑N` součet nepushnutých commitů ve všech lokálních větvích z doby skenu, Synchronizace aktuální větev vůči sledované větvi, živě. U téhož repa tak Dashboard hlásil `↑45` a Synchronizace „pozadu o 25, napřed 0“. Obojí teď počítá jedna funkce: `↓N ↑N` ve sloupci GIT je aktuální větev vůči sledované větvi (podle posledního fetch, stejná čísla jako `↓ ↑` v Synchronizaci a v `repo-doctor sync`), nepushnuté commity v ostatních větvích jsou zvlášť jako `⎇N`. Měří se vždy vůči remotu, který má větev nastavený, i když má repo víc remotů. Po fetch nebo dohnání v Synchronizaci převezme Dashboard živý stav. JSON report má ve `state` nová pole `upstream`, `ahead` a `behind` (`schema_version` zůstává 3).
- **Sken tajemství v aktuálních souborech u velkých rep (#285):** `gitleaks` procházel celý pracovní strom včetně ignorovaných složek (`node_modules`, `build`, `.gradle`, `.venv`…) a u velkých rep nedoběhl ani za 900 s, i když se jeho nálezy z těch složek stejně zahazovaly. Teď dostane jen sledované a nesledované neignorované soubory, stejně jako vestavěný skener, takže sken trvá úměrně sledovanému obsahu. Nálezy ve sledovaných souborech i jejich otisky se nemění.
- **Dvojí „Nekompletní sken“ u timeoutu historie (#285):** gitleaks spotřeboval celý `limits.history_timeout_s`, vestavěný skener pak začínal bez času a oba přidaly nález se stejným otiskem. Oba skenery mají teď společný limit: gitleaks smí použít nejvýš polovinu, vestavěný skener zbytek. Za časový limit je jediný nález, ve kterém je, který skener nedoběhl.
- **Barvy filtru závažnosti (#285):** řádky ▲ HIGH / ◆ MED / ● LOW ve filtru v levém panelu mají barvy závažnosti (značka i popisek) jako zbytek aplikace.
- **Tvary podle čísla u tajemství (#285):** anglicky stálo „1 secrets by hand“ ve sloupci Další krok, v náhledu i ve stavovém řádku karty repa („1 secrets have to be replaced“) a „5 PR waiting for CI“ v řádku „Co teď“. Jednotné a množné číslo mají teď vlastní texty v obou jazycích.
- **Přesnost kontrol podle auditu skutečného repa (#285):**
  - `email-exposure`: hlásila jen adresu z `git config`. Druhou osobní adresu téhož člověka na jiné doméně, použitou pod variantami jeho jména, nenašla. Teď se za tvoje jména berou i login z noreply adresy hostingu a jména u commitů s tvou nebo noreply adresou, porovnávaná bez diakritiky a oddělovačů. Adresa na jiné doméně, která se v historii objevuje jen pod tvými jmény, je zvláštní nález „Další osobní adresa“ (LOW, pravděpodobný). Adresa, kterou používá i někdo jiný, a roboti se nehlásí. Commity se počítají i z tagů, nejen z remote větví.
  - `forge-security-features`: když GitHub stav funkcí nevrátil (token bez práv správce), kontrola mlčela, jako by bylo vše zapnuté. Teď si stav zjistí i bez práv správce z API alertů („Dependabot alerts are disabled“, „Secret scanning is disabled“). Co ani tak zjistit nejde, je přeskočené s důvodem, nebo k nálezům přibude upozornění na neúplný sken. `forge-security-alerts` u alertů vypnutých v repu neříká „token nemá oprávnění“, ale že jsou vypnuté.
  - `project-docs-missing` a detail repa: „přispívají 4 lidé“ byl jeden člověk pod třemi variantami jména a adresy plus `dependabot[bot]`. Autoři se teď počítají jako lidé: bez robotů, sloučení podle adresy, jména a loginu z noreply adresy a podle `.mailmap`. Kontrola i detail repa používají stejnou funkci.
  - `forge-mirror-drift` už nehlásí znovu totéž co `default-branch-behind`, když je lokální výchozí větev jen pozadu za staženým `origin/…` a ten odpovídá hostingu. Rozjeté větve a hosting napřed před staženým stavem hlásí dál.
  - `autorun-files`: text nálezu u instrukcí pro AI asistenta (`CLAUDE.md`, `AGENTS.md`…) je neutrální a hodí se pro vlastní i cizí repo: „než asistenta v repu spustíš, zkontroluj, co v nich je“. Hlásí se dál i ve vlastním repu.
  - `deps-install-scripts`: shoda čísla ve větě („1 dependency runs“, „2 závislosti spouštějí“). Volitelný balíček jen pro některé systémy (`fsevents`) se počítá dál, ve zprávě je ale označený `(jen darwin)`.
  - `secrets-tree` a `secrets-history`: „Obecné tajemství“ HIGH u hodnot, které tajemstvím zjevně nejsou. Šlo o mapování názvů pravidel (`"anthropic-api-key": "anthropic-key"`) a o zástupné `change-me-in-production` v testu. Zástupné hodnoty se poznají i s pomlčkou (`change-me`, `replace-me`). Název jiného klíče (jen malá písmena ve slovech, bez číslic, jedno slovo `key`/`token`/`secret`…) obecné pravidlo nehlásí, a to ve stromu i v historii (i v commitech mimo větve). Stejné hodnoty od gitleaksu se počítají mezi skryté vymyšlené. Obecné tajemství v ukázce (odhad, „vypadá jako ukázka“) má závažnost LOW místo HIGH. Formát poskytovatele zůstává HIGH i v návodu.
  - `license-compat` hlásil `pyinstaller` (GPL-2.0-only) z `requirements-build.txt` a extra `build` u projektu s MIT. Soubory požadavků s `build`/`packaging` v názvu a extra `dev`, `test`, `docs`, `build`… v `[project.optional-dependencies]` se teď berou jako vývojové, takže se u nich licence nekontroluje. Balíček, který je i v běhových `dependencies`, se kontroluje dál. PyInstaller (GPL s výjimkou pro bootloader) se nehlásí vůbec.
- **Hláška `scan --scheduled` v nastaveném jazyce:** odmítnutí kombinace `--scheduled` s `--report` nebo `--output` se vypisovalo vždy česky, i s `--lang en`. Text je teď přeložený.
- **Šipky a `h` / `l` v potvrzovacím dialogu:** klávesy měly přepínat mezi tlačítky, ale byly navázané na akci, kterou dialog nemá, takže nedělaly nic a fungoval jen `Tab`. Teď `←` / `h` vybere „Zrušit“ a `→` / `l` potvrzovací tlačítko; výchozí volba zůstává „Zrušit“.
- **Ostatní obrazovky po prvním ostrém použití (#285):**
  - Export: po exportu z pole cesty (`Enter`) zůstával fokus v poli a číslice záložek (`4` Nastavení…) se psaly do cesty. Po úspěšném exportu se fokus vrátí na výběr formátu a záložky fungují.
  - Repo jen na hostingu (sken z kopie v mezipaměti) nenabízí léčbu: náhled na Dashboardu, patička karty repa i fáze nahoře ukazují jako další krok klon (`3` Vzdálená repa), fáze jsou `sken → klon → léčba`; odeslání oprav se u něj nenabízí.
  - Úklid ukazuje průběh (`Počítám velikosti… 2/37 · repo`) a hlavičku tabulky hned od začátku. Spočítané velikosti platí do dalšího skenu nebo úklidu, návrat na obrazovku je nepočítá znovu; `ctrl+r` je spočítá znovu ručně.
  - Karta repa: dlouhé ID kontroly (`forge-no-branch-protection`) se zkrátí výpustkou a od zprávy ho vždy dělí mezera; celé ID je v titulku diagnózy.
  - Vzdálená repa: popis využije volnou šířku řádku a když se nevejde, končí výpustkou. Sloupec „stav“ (skoro vždy prázdný) zmizel, archiv a fork jsou štítek u názvu repa.
  - Nastavení: seznamy kontrol a zápisů MCP nemají vlastní posuvník vedle posuvníku stránky, stránka se posouvá za vybraným řádkem. Horní a spodní lišta počítají šířku stejně i před rozvržením obrazovky, takže stav připojení a `esc zpět` jsou na všech obrazovkách na stejném místě.
  - Nápověda: klávesy mají ve zvýrazněném poli mezeru i vpravo a zalomená odrážka pokračuje pod textem, ne u levého okraje.
  - Hostingy: místo „neotestováno (T)“ po skenu, který z hostingu četl, je stav z posledního skenu s časem a počtem rep (`✓ sken 2026-12-18 10:46 · 12 rep`); `T` dál otestuje připojení hned.
- **Mezera za popiskem v diagnóze na kartě repa:** v angličtině je popisek „confidence“ delší než sloupec počítaný pro české popisky, takže hodnota stála hned za ním (`confidencecertain`). Šířka sloupce se teď bere z nejdelšího přeloženého popisku, u jednoho nálezu i u skupiny stejných nálezů.

## [0.4.9] – 2026-12-17

### Přidáno
- **Volitelné ověření, jestli nalezený token platí (#258):** platný token je naléhavý, zneplatněný jen úklid historie. Na kartě repa klávesa `t` u nálezu `secrets-tree` nebo `secrets-history` (v CLI `repo-doctor verify-token <repo> --finding <otisk>`, bez `--finding` vypíše nálezy s otisky) ukáže náhled s přesnou adresou, kam token odejde, a čeká na potvrzení s výchozí volbou „Zrušit“. Pak pošle jeden dotaz jen pro čtení „kdo jsem“ na oficiální API poskytovatele podle formátu tokenu: GitHub, GitLab, npm, Slack, Hugging Face, DigitalOcean a Stripe. Token jde jen k poskytovateli, který ho mohl vydat: GitLab jen podle remote repa (gitlab.com, nebo tvůj https hosting typu gitlab na stejném hostu), GitHub ne při remote na GitHub Enterprise z konfigurace; jinak se ověření odmítne bez jediného dotazu. Jen https, bez přesměrování a proxy z prostředí, limit 10 s, bez opakování. Výsledek je platí / neplatí / nejde ověřit: „platí“ zvýší jistotu nálezu na jistou, „neplatí“ nález neschová ani nesníží jeho závažnost. Token se čte až při akci, je jen v paměti a nikam se nezapisuje ani nevypisuje, z odpovědi zůstane jen výsledek. Ve výchozím stavu se nic neověřuje; sken, plánovaný sken, `guard` ani MCP server ověření nespustí a v offline režimu se odmítne. PyPI a AWS dotaz jen pro čtení nenabízejí, proto se neověřují.
- **Důvod skrytí nálezu a statistika hlučných pravidel (#257):** `a` na kartě repa otevře dialog, kde jednou klávesou zvolíš důvod – `p` planý poplach, `a` přijaté riziko, `t` testovací data, nebo `v` vlastní důvod textem jako dřív. Druh důvodu se uloží u záznamu allowlistu (`kind = "false_positive" | "accepted_risk" | "test_data"`); starší záznamy bez něj fungují dál a skrývají stejně. Nastavení má v tabulce allowlistu sloupec „druh“ a pod ní řádek s kontrolami, které se nejčastěji skrývají jako plané; totéž vypíše `repo-doctor config allowlist [--top N]` i s počty podle druhu. Statistika se počítá jen z `config.toml` na tvém počítači, nic se nikam neodesílá. Klávesy dialogu jdou přemapovat v `[keys]`.
- **Korpus pro měření přesnosti kontrol (#256):** 32 malých ukázkových rep, která test postaví za běhu (bez sítě, nic převzatého z cizích projektů) podle podob ze skutečných veřejných projektů: testovací `.env` s nevinnými hodnotami, klíč v návodu, knihovna bez lockfile, monorepo s Gradle a Maven wrapperem, testy přes `make` a `npm run`, zástupné cesty do domovské složky, `workflow_run` s kódem z PR, Dockerfile bez `USER` a další. U každého je napsané, co se má najít (kontrola, závažnost, jistota) a co ne. `tests/test_corpus.py` počítá přesnost a úplnost a selže, když klesnou pod zaznamenanou úroveň; sken korpusu trvá asi 5 s. Známé chyby kontrol jsou v korpusu označené jako očekávané selhání s důvodem a test ohlásí, až je někdo opraví. Ruční skript `python -m tests.oss_corpus` stáhne šest připnutých veřejných projektů přesně na zadaný commit, naskenuje je offline a vypíše rozdíl proti označeným očekáváním; do testů ani CI nepatří.

### Změněno
- **Stejné nálezy v jednom řádku (#255):** nálezy téže kontroly a téhož pravidla (např. 31× nepřipnutá akce) jsou v MD a HTML reportu a na kartě repa jeden řádek s počtem míst a rozbalovacím seznamem. Na kartě Enter skupinu rozbalí, diagnóza skupiny ukáže místa a postup jednou pro všechny; otevřít soubor a skrýt nález (allowlist) jde u jednotlivého místa. JSON report má dál všechny jednotlivé nálezy a navíc `repos[].groups` (kontrola, pravidlo, nejvyšší závažnost, počet a otisky nálezů; `schema_version` zůstává 3). Otisky se nemění, skryté nálezy zůstávají skryté.
- **Jeden strop srážky na kontrolu (#255):** strop platil zvlášť pro každou závažnost, takže když se část nálezů jedné kontroly přeřadila z MED na LOW (nepřipnuté akce podle vlastníka, #254), skóre kleslo, i když se nic nezhoršilo. Teď má kontrola jeden strop podle svého nejzávažnějšího nálezu (▲ 50, ◆ 18, ● 6) a méně závažné nálezy ho jen doplní. Snížení závažnosti nálezu tak skóre nikdy nesníží.
- **ci-security: nepřipnuté akce podle vlastníka a refu (#254):** všechny nepřipnuté akce byly dřív stejně MED, ať šlo o `actions/checkout@v4`, nebo o akci třetí strany na větvi `@master`. Teď je akce GitHubu (`actions/…`, `github/…`) na tagu LOW a na větvi MED, akce třetí strany MED na tagu i na větvi a HIGH jen ve workflow s tajemstvími (jako dřív). Větev se mění s každým pushem bez vydání: zpráva to u ní říká, mezi nepřipnutými akcemi workflow je první a data nálezu mají `owner` a `ref_type`. Klíč nálezu se nemění, takže výjimky v allowlistu dál platí, a připnutí na SHA v Léčbě funguje pro všechny.
- **deps-vulnerable: přímá a tranzitivní, běhová a vývojová závislost (#254):** zpráva i data nálezu říkají, jestli je zranitelný balíček přímá, nebo tranzitivní závislost a jestli je běhová, nebo jen vývojová – podle `package-lock.json`, `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`, `composer.lock`, `pubspec.lock` a manifestů; kde to nejde poznat, stojí tam „nezjištěno“. Zranitelnost jen vývojové závislosti je o stupeň níž než v OSV; tranzitivní běhová si závažnost nechává a škodlivé balíčky (`MAL-…`) zůstávají vždy HIGH.
- **Identifikátor schématu JSON reportu:** `$id` schématu je `urn:repo-doctor:report-schema:v3`, bez adresy účtu na hostingu.
- **Jistota nálezu a posouzení citlivých souborů podle obsahu (#252):** každý nález má vedle závažnosti jistotu – jistý, pravděpodobný nebo odhad. Je v JSON reportu (`findings[].confidence`, `schema_version` je 3), v MD a HTML reportu u závažnosti, na kartě repa (řádek „jistota“ v diagnóze) i v MCP. Do pásma HIGH (skóre 1–39) a do skupiny HIGH v triáži sráží repo jen jisté a pravděpodobné nálezy; HIGH odhad body strhne se stejnými stropy, ale počítá se k MED a LOW (na kartě `▲?`). `env-committed` u `.env` a `terraform.tfvars` čte obsah: jen zástupné, prázdné, logické či malé číselné hodnoty dají LOW odhad, hodnota vypadající jako tajemství (stejná pravidla a entropie jako skener tajemství) zůstane HIGH. Zástupná musí být celá hodnota (`changeme-<token>` není), odkaz na proměnnou jen celý (`$VAR`, `${VAR}`, `${VAR:-…}` s nevinnou výchozí hodnotou), v URL se posuzuje uživatel, heslo (vše do posledního `@`, i s `/`) i části cesty a dotazu, pod klíčem typu heslo je tajemstvím i malé číslo (`DB_PASSWORD=1234`, `PIN=4821`, ne `TOKEN_TTL=3600`) a klíče typu heslo se poznají i slepené (`DBPASSWORD`, `GITHUBTOKEN`) nebo končící na `_KEY`; `BYPASS_CACHE`, `AUTHOR` či `PRIMARY_KEY` tajemství nejsou. U odhadu oprava i karta žádají výměnu hesel jen podmíněně (pokud soubor někdy obsahoval skutečné hodnoty, zůstaly v historii, kde je hledá `secrets-history`) a v seznamu nálezů je HIGH odhad označený `▲?`. Privátní klíče, stav Terraformu, kubeconfig a podobné se hlásí jako dřív. Tajemství v `docs/`, `examples/`, testech a souborech `.md`/`.rst` mají o stupeň nižší jistotu a označení „(vypadá jako ukázka)“; nezahazují se a token s formátem poskytovatele zůstává aspoň pravděpodobný. S gitleaksem i bez něj platí totéž. Pravidlo „Connection string s heslem“ najde i heslo obsahující `/`. Otisky nálezů se nemění, allowlist platí dál.

### Opraveno
- **Zbytky po milníku přesnost u kontrol (#277):**
  - `ci-security`: nedůvěryhodná proměnná GitLabu bez uvozovek uvnitř substituce příkazu v dvojitých uvozovkách (`"$(git log $CI_COMMIT_BRANCH)"`, i `` "`…`" ``) se hlásí – substituce začíná novou příkazovou řádku a proměnnou rozdělí na slova. `"$(git log "$CI_COMMIT_BRANCH")"` se nehlásí (dřív ano). Nepřímé `${!CI_COMMIT_BRANCH}` se hlásí i v uvozovkách jako high: obsah proměnné se vezme jako název a index pole (`a[$(příkaz)]`) se vyhodnotí jako kód. Výjimka pro `[[ … ]]` zůstává stejně přísná.
  - `docker-hygiene`, `python-risks`, `shell-risks`, `iac-risks`, `js-risks`, `code-risks`, `compose-risks`: nálezy nesou pravidlo (`kind`, např. `pipe-to-shell`, `sql-concat`, `root-user`), takže se do jednoho řádku seskupí jen stejné nálezy, ne různá pravidla jedné kontroly. Klíče a otisky nálezů se nemění, allowlist skrývá dál totéž. `kind` je i v JSON reportu a v diagnóze na kartě repa (řádek „typ“).
  - `curl | sh` (`shell-risks`, `ci-security`, Dockerfile): hledání roury za `curl`/`wget` je lineární – dřív se od každého `curl` na řádku zkoušelo až 500 znaků, takže řádek plný `curl ` stál stokrát víc než jeho délka. Nalezené úseky jsou stejné (test porovnává s původním vzorem).
  - Ověření tokenu: instalační token GitHub App (`ghs_`, i `GITHUB_TOKEN` z Actions) nemůže volat `/user` a vždy skončil „nejde ověřit“. Teď se ověří dotazem na `api.github.com/rate_limit` (jen počty dotazů, žádná data, do limitu se nepočítá); „platí“ jen tehdy, když odpověď ukazuje limit přihlášeného tokenu, protože bez přihlášení odpoví také 200. Ostatní pravidla ověření (pevný host, bez přesměrování, odmítnutí u GitHub Enterprise, jeden dotaz, token se nikam neuloží) platí beze změny.
- **HTML report na úzké obrazovce (#277):** pod 640 px se sloupec „kde“ neschovává, ale přesune se pod text nálezu – u skupiny stejných nálezů i s rozbalovacím seznamem míst, který dřív na telefonu nešel otevřít. Bez JavaScriptu navíc, report zůstává jeden soubor bez externích zdrojů.
- **Zpevnění po milníku přesnosti (#277):**
  - TUI: pozdní výsledek z vlákna po zavření obrazovky už nepoužívá vnitřní modul Textualu (`textual._context`); obrazovka si aplikaci zapamatuje při spuštění práce. Test hlídá, že aplikace žádný vnitřní modul Textualu neimportuje.
  - Credential helpery z globální konfigurace: dotaz na ně měl limit 5 s; pod velkou zátěží stroje vypršel a fetch pak běžel bez helperů uživatele. Limit je teď stejný jako u ostatních příkazů gitu a nezdařený dotaz se do konce běhu nepamatuje.
  - Testy TUI čekají na stav aplikace (běžící sken, dialog, doběhlé workery včetně těch spuštěných během čekání), ne na pevnou pauzu; pod zátěží stroje dřív občas selhaly.
  - Workflow týdenní aktualizace závislostí přiřazuje PR podle proměnné repozitáře `PR_ASSIGNEE`; bez ní zůstane PR bez přiřazení.
- **Vady kontrol nalezené korpusem (#273):** výjimky jen pro přesně určený neškodný tvar, cokoli jiného se hlásí dál; korpus už nemá žádnou známou vadu.
  - `env-committed`: ladicí keystore Androidu (přesně `debug.keystore` vedle `build.gradle`/`build.gradle.kts` modulu nebo ve složce `.android`) je LOW, pravděpodobný – heslo `android` je veřejně známé. Keystore s jiným názvem nebo jinde zůstává HIGH. Nově se poznají `kubeconfig.yaml`, `kubeconfig.yml` a `*.kubeconfig.yaml`/`.yml`.
  - `ci-security`: nedůvěryhodná proměnná GitLabu bez uvozovek uvnitř `[[ … ]]` (`if [[ $CI_COMMIT_BRANCH == "main" ]]`) se nehlásí jako vložení – jen když test neobsahuje aritmetiku, `-v`, substituci příkazu ani rozšířené `${…}`. `[ $VAR = x ]`, `echo [[ $VAR ]]` a `[[ … ]] && eval $VAR` se hlásí dál.
  - `git-config-risks`: `core.editor` s holým názvem běžného editoru (`vim`, `nano`…, bez voleb, cesty a znaků shellu) a `merge.<x>.driver` s hodnotou přesně `true` nebo `false` se nehlásí jako podvržený příkaz; `vim -c '!…'`, `sh -c …`, `./vim` nebo `true; …` ano.
  - `gitmodules-gitattributes`: `merge=ours`, jehož jediná nastavená volba je `driver = true` (nebo `false`), se nehlásí jako vlastní ovladač.
  - `autorun-files`: `.vscode` a `.claude` se poznají jen jako celá složka cesty (`foo.vscode/tasks.json` není nastavení VS Code) a `.claude/settings.json` i `.claude/settings.local.json` se hledají i v podsložkách monorepa.
- **Mezery v detekci z nezávislé kontroly (#266, konfigurace gitu, CI, závislosti, statická analýza a infrastruktura):** ověřeno na vyrobených repech, ke každému bodu test.
  - `git-config-risks`: `[http] sslVerify` bez `=` je pro git zapnuté a už se nehlásí jako vypnuté; `credential.helper = store --file=…` (i pro konkrétní URL) má varování o heslech v čistém textu a jmenuje soubor.
  - `ci-security`: `.gitlab-ci.yml` se značkou `!reference` se kontroluje (dřív jen „nekompletní sken“). Stažení a spuštění se pozná i jako `sh -c "$(curl …)"`, `bash <(curl …)`, `curl … | python3 -` a přes řádky spojené zpětným lomítkem, stejně v Makefile, `package.json`, Dockerfile a shell skriptech; text v uvozovkách za `echo` se nehlásí, substituce `$( … )` a `` `…` `` v dvojitých uvozovkách (`echo "$(curl … | sh)"`) ano. Zápis nedůvěryhodné proměnné do `GITHUB_ENV` se najde i přes `tee -a`, blok `{ …; } >>`, heredoc a s proměnnou z `env:` jobu nebo workflow.
  - `deps-vulnerable`: katalog verzí Gradle s tabulkou ve `[versions]` (`{ strictly = "4.12.0" }`) se čte; opravená verze se u Mavenu najde i s kvalifikátorem (`31.0-jre`, `5.3.0.RELEASE`). `requirements/*.txt` a `*-requirements.txt` se poznají (i v `supply-chain`).
  - `supply-chain`: `package-lock.json` verze 1 (strom `dependencies`) se analyzuje a `yarn.lock` bez `integrity` se hlásí.
  - `python-risks`: SQL skládané přes `+` s textem za proměnnou a `execute(text(f"…"))` se hlásí, `IN ({placeholders})` s parametry ne; `zf.extractall()` u zipu se nehlásí jako `tarfile`.
  - `js-risks`: JWT `none` kdekoli v seznamu algoritmů; CORS `*` jen s `credentials: true` ve stejném objektu nebo bloku; `shell: true` jen v souboru, který `child_process` opravdu importuje.
  - `trojan-source`: spojovače U+200C/U+200D vedle znaků ASCII a značky směru (LRM, RLM, ALM) na řádku bez písma psaného zprava; emoji, perština a hebrejský text se nehlásí. `shell-risks` pozná shebang `#!/usr/bin/env -S bash -e`.
  - `iac-risks`: heslo zapsané přímo v úloze Ansible (i ve volném zápisu `password=…`) a `ansible_password` / `ansible_ssh_pass` v inventáři YAML i `hosts.ini` jsou MED nález hesla v čistém textu.
  - `docker-hygiene`: `curl -okernel.tgz`, `-dkey=1` ani `-ukarel:x` se nehlásí jako `curl -k`, `sudo curl -k` ano; dvě `EXPOSE 22` mají každá vlastní klíč.
- **Tajemství: mezery v detekci z nezávislé kontroly (#266):**
  - S nainstalovaným gitleaks platí vestavěná pravidla stejně jako bez něj. Vestavěný skener teď běží vždy (ve stromu i v historii) a gitleaks přidá jen nálezy, které nemá; dřív s gitleaks chyběly tokeny Discordu, Mailgunu, PyPI, Tailscale, Telegramu, Slacku `xapp-`/`xoxp-` a klíče servisních účtů Google Cloud a `.npmrc`, `.docker/config.json` i Azure se jmenovaly „Obecné tajemství“. Obecná pravidla gitleaksu ve fixturách se vynechají jako u vestavěného skeneru. Nestihne-li gitleaks proběhnout, výsledky vestavěného skeneru zůstanou. Klíče nálezů jsou s gitleaks i bez něj stejné.
  - `repo-doctor:allow` na commitnutém řádku platí i pro nálezy gitleaksu v historii: gitleaks pole `Line` nevypisuje, řádek se proto přečte z commitu.
  - Zjevně vymyšlené hodnoty za prefixem poskytovatele (`tskey-auth-xxxx…`, Telegram se samými `x`, `hf_YOURTOKENHERE…`) se nehlásí.
  - Samotný klíč účtu Azure Storage se najde i bez `AccountKey=`.
  - Notebook: každý textový výstup buňky se prohledá zvlášť, takže se najde každé tajemství, ne jen jedno.
  - Binární soubory mimo archivy (spustitelné, `.pyc`, databáze) se prohledají v tisknutelných úsecích; větší než limit se hlásí jako `scan-incomplete` (kromě obrázků, zvuku, videa, písem a PDF).
  - Historie: poslední stash po vyčištění reflogu, zahozené stashe a zprávy úplně nedosažitelných commitů se prohledají.
  - Maskování přihlašovacích údajů v URL (logy, chyby gitu, adresy remote) zvládne heslo s `/` i `@` (`https://u:pa/ss@host`).
  - Jar Gradle wrapperu repo-doctor kontrolním součtem neověřuje (oficiální součty se s aplikací nedodávají); ruční postup je v popisu `supply-chain`.
- **Klíče nálezů tajemství s gitleaks (#266):** nález, který dřív hlásil jen gitleaks pod svým názvem pravidla a teď ho najde i vestavěný skener, má nově vestavěný klíč (stejný s gitleaks i bez něj). Záznam v allowlistu s původním klíčem přestane platit a nález je potřeba skrýt znovu.
- **personal-data: velikost písmen s diakritikou a cesty různých uživatelů (#266):** výraz s diakritikou v jiné velikosti písmen (`ŽLUŤOUČKÝ` pro `žluťoučký`) se najde i v historii. Cesty do domovských složek různých uživatelů se stejným počátečním písmenem jsou samostatné nálezy (druhý má klíč `home:n***#2:…`, první se nemění). Vlastní domovská složka v historii má zprávu „přidal cestu do tvé domovské složky“ místo „tvůj výraz /***“ a nehlásí se podruhé, je-li i v aktuálních souborech.
- **TUI: pád po zavření obrazovky, než doběhla práce ve vlákně:** stejná chyba jako u Odeslání oprav a Vzdálených rep zůstala na obrazovkách Synchronizace, Úklid, Nástroje, Složky, Léčba, Nastavení a v dialogu složky i v průvodci. Kdo obrazovku zavřel dřív, než doběhlo načítání, shodil aplikaci (`NoMatches` nebo `NoActiveAppError`). Teď všechny obrazovky předávají výsledek z vlákna jednou společnou cestou: zavřená obrazovka ho nekreslí a hotový krok (úklid, dohnání, léčba, klon) aspoň oznámí. Hotová léčba po zavření obrazovky už nikam nepřepíná. Test hlídá, že nová obrazovka s prací ve vlákně jinou cestu nepoužije.
- **TUI: jednorázový sken ukazoval změnu „od včerejška“ z uložené historie:** se složkami z příkazové řádky ukázal stavový řádek změnu počtu nálezů, která patří obvyklým složkám. Teď se u jednorázového skenu neukazuje.
- **TUI: filtr kategorie na přehledu bez klávesy a stavu:** řádek „kategorie“ v bloku FILTR teď má zaškrtávátko a klávesu `alt+4` (kategorie dokola) jako ostatní filtry.
- **README uvádělo balíček AUR:** ten neexistuje, zmínka je pryč.
- **Léčba poškozovala soubory a nabízela opravy, které nejdou udělat (#259):** oprava, která přepisuje existující soubor, zahodila spustitelný bit (`100755` → `100644`) a bajty mimo UTF-8 (komentář v Latin-1 v `.gitignore` nebo `Dockerfile`) nahradila znakem `�`. Do souboru s CRLF připisovala řádky s LF. Teď se zachová režim souboru z gitu, bajty i konce řádků; symlink se nikdy nepřepíše na obyčejný soubor. `line-endings` uloží nativní CRLF soubory (`.bat`, `.ps1`…) v gitu s LF, takže pracovní strom po sloučení zůstane čistý a další sken nehlásí `uncommitted`. `compose-risks` označí jako opravitelné jen služby, u kterých oprava jde udělat: služba s `ports: ["3306:3306"]` už neblokuje opravu jiné služby a důvod odpovídá zápisu. `docker-hygiene` s `USER root` za `CMD` přidá `USER 65534:65534` na konec, aby platil. `repo-doctor fix --variant kontrola:varianta` hodnotu přijme (dřív „Neznámé kontroly“) a náhled ukazuje jeden složený diff na soubor, stejný jako výsledná větev. Hlavička popisů kontrol uvádí automatickou opravu správně (hlídá to test) a hláška píše „1 soubor“ místo „1 souborů“.
- **TUI: chybějící editor zablokoval aplikaci:** `o` na kartě repa s editorem, který není nainstalovaný (např. výchozí `vi`), nechal terminál prázdný a aplikace nereagovala ani na `Esc` a `Ctrl+C`. Textual obnoví obrazovku po pozastavení jen při normálním konci, ne po výjimce. Obrazovka se teď obnoví vždy a ukáže chybu „Editor … není nainstalovaný“. Totéž platí pro instalaci nástroje v terminálu na obrazovce Nástroje.
- **TUI: složky z příkazové řádky přepsaly uložený sken:** `repo-doctor ~/jina-slozka` slibuje, že se nic neukládá, ale nejdřív ukázal starý výsledek všech složek a sken zadané složky (po `R`) uložil jako poslední výsledek i do historie. Další obyčejné spuštění pak ukázalo jen tu složku. Teď se zadané složky skenují hned po startu a uložený sken ani historie se nemění.
- **TUI: filtry alt+1/2/3 v linuxovém terminálu nefungovaly:** terminál posílá Alt jako ESC + znak a Textual 8 sekvence ESC 1/2/3 převádí na znaky ¡ ™ £ (zkratky Option z macOS), takže filtr ▲ HIGH, ◆ MED a ● LOW nikdy nepřišel. Zkratky s Alt a číslicí teď reagují i na tyto znaky (i po přemapování v `[keys]`).
- **TUI: pole organizace v dialogu hostingu nebylo vidět:** v dialogu Přidat / Upravit hosting vzalo pole „uživatel“ celou šířku (pravidlo `.dialog Input { width: 100% }`), takže pole „organizace / skupina“ vedle něj se nevykreslilo a psaný text nebyl vidět. Obě pole se teď dělí o řádek.
- **Tajemství: `repo-doctor:allow` nefungoval s gitleaks:** s nainstalovaným gitleaks se komentář `repo-doctor:allow` na řádku neuplatnil (gitleaks zná jen `gitleaks:allow`), takže nález zůstal. Výsledky gitleaks se teď filtrují stejně jako vestavěný skener.
- **TUI: lišta záložek mezi 121 a 131 sloupci (anglicky):** lišta zkrátila názvy záložek a vynechala název aplikace, jen aby se vešel dlouhý stav připojení. Záložka „Tools“ má totiž plný i zkrácený název stejný, takže zkrácené záložky vypadaly jako plné. Záložky teď mají přednost: nejdřív se zkrátí stav připojení na `● online`.
- **TUI: pád Vzdálených rep po rychlém odchodu:** když se obrazovka zavřela dřív, než hosting vrátil seznam rep, aplikace spadla na chybějícím widgetu (`NoMatches '#remote-page'`). Pozdě doběhlý seznam se teď nekreslí.
- **TUI: příkaz Theme v paletě shodil aplikaci:** paleta (`ctrl+p`) nabízela vestavěný příkaz Textualu „Theme“. Styly repo-doctoru znají jen vlastní téma, takže jiné (např. `textual-light`) skončilo chybou stylesheetu a pádem. Příkaz v paletě už není.
- **TUI: allowlist v Nastavení ukázal jen hlavičku:** tabulka skrytých nálezů na konci posuvné obrazovky dostala jen zbytek místa, takže řádky nebyly vidět a `d` odebíralo naslepo. Tabulka teď roste podle počtu záznamů (nejvýš 12 řádků).
- **Méně planých nálezů (#253):** sken veřejných projektů ukázal nálezy, které nic neznamenají.
  - `deps-lockfile-missing` hlásil MED u npm a Python knihovny (express). Publikovaná knihovna (npm balíček s `files`/`main` bez `private`, Python balíček s `[build-system]` bez spouštěcího bodu) teď dostane LOW s vysvětlením. Odhad je opatrný: v pochybnostech jde o aplikaci a zůstává MED.
  - `tests-not-in-ci` nepoznal testy spouštěné přes `make richtest` (cobra). Kontrola teď čte cíle v Makefile (i závislosti, `$(MAKE) -C`, `include`), skripty v `package.json` (`npm run`, `pnpm`, `yarn`, `bun`) a recepty v `justfile` a dohledá, kam volání vede. Nic se nespouští, hloubka i velikost souborů jsou omezené. CI, které testy opravdu nevolá, se hlásí dál.
  - `personal-data` hlásil zástupná jména v cestách (domovská složka uživatele `hello` nebo `foobar`). Seznam vzorových jmen je delší (`foobar`, `hello`, `someone`, `user1`…).
  - `shell-risks` hodnotil vygenerované `gradlew` a `mvnw`. Poznají se podle jména a hlavičky generátoru a přeskakují se; ručně psaný skript stejného jména se hodnotí dál.
  - `supply-chain` a `scan-incomplete` hlásily jar Gradle/Maven wrapperu v podsložce monorepa (`služba/gradle/wrapper/gradle-wrapper.jar`). Výjimka teď platí i v podsložkách, ale jen na místě wrapperu.
- **Zpevnění po #253 (#265):** obsah skenovaného repa je nedůvěryhodný vstup a tři nové výjimky šly zneužít.
  - `tests-not-in-ci` se na vyrobeném Makefile nebo justfile zasekl: výrazy pro pravidla a recepty byly na dlouhém řádku kvadratické až kubické (řádek s pár tisíci mezer = desítky sekund, delší minuty). Výrazy teď nemají překrývající se části a řádek delší než 4096 znaků (i spojený z pokračování `\`) se nečte.
  - `shell-risks`: hlavička generátoru v `gradlew`/`mvnw` vypnula celou kontrolu souboru, takže stačilo dopsat komentář a schovat `curl … | sh` nebo `eval`. Hlavička teď vypne jen pravidlo o chybějícím `set -e`, rizikové vzory se hlásí dál.
  - `supply-chain` a `scan-incomplete`: jar wrapperu se přeskočí, jen když je ve stejné složce v gitu i `gradle-wrapper.properties`, resp. `maven-wrapper.properties` (i v kořeni). Jar jen se jménem a cestou wrapperu se hlásí jako dřív.
- **TUI: texty odkazovaly na zrušené „Notifikace“:** dialogy „Vyléčit a dotáhnout“ a „Dotáhnout automaticky“, hláška po spuštění workflow a nápověda posílaly uživatele do bloku Notifikace, který od #215 nahradil blok „Běží a čeká“. Texty teď jmenují blok „Běží a čeká“ (anglicky Running and waiting).

## [0.4.8] – 2026-12-16

### Opraveno
- **Instalace na Arch Linux:** README radilo balíček `repo-doctor-bin` z AUR, který neexistuje, a `PKGBUILD` z vydání stahoval tarball z tagu `v0.4.7` (tagy jsou bez „v“, takže 404). README teď popisuje instalaci balíčku z vydání přes `sudo pacman -U`, `PKGBUILD` míří na správný tag a test vydání to hlídá. Rada k aktualizaci u pacmanu už neodkazuje na AUR helper.
- **TUI: nadpis „Běží a čeká“ v angličtině:** delší překlad (RUNNING AND WAITING) se s počtem položek zalomil do dvou řádků levého panelu. Když se nevejde, počet se připojí bez tečky, případně se vynechá.
- **TUI: anglické texty Hostingů a Vzdálených rep:** rámeček obrazovky Hostingy měl v angličtině český nadpis a Vzdálená repa psala „1 repositories without a local clone“.
- **TUI: pád stránky Odeslání oprav po rychlém zavření:** když se stránka zavřela dřív, než doběhlo zjišťování stavu větve (např. `p` a hned `Esc`), aplikace spadla na chybějícím widgetu. Stav se teď jen zapamatuje pro přehled.
- **Dozvuky #230:** vysvětlení skóre v hlavičce karty se v užším terminálu neuřízne a pokračuje na dalším řádku. Náhled na přehledu u repa bez opravné větve (nebo se sloučenou) píše „není co odeslat“. MCP nástroj `last_scan_summary` vrací pole `language` s jazykem textů nálezů a upozorní, když je uložený sken v jiném jazyce, než ve kterém server běží.
- **TUI: nesrovnalosti z průchodu na repech bez remote (#230):** TUI v jiném jazyce už neukáže uložený sken s texty nálezů v jazyce, ve kterém vznikl (sken z TUI, plánovaný sken nebo MCP server) – sken si pamatuje jazyk a v jiném jazyce se po startu udělá nový. Opravná větev už sloučená do výchozí (0 commitů navíc) se nepočítá do „Co teď“, „Běží a čeká“ ani do sloupce „Další krok“ a stránka Odeslání řekne, že není co odesílat; akce bez zadané větve berou nejnovější nesloučenou. U repa bez remote je cesta jen přes lokální merge: karty, „Další krok“, patička, časová osa i postup v řádku s drobečky (`✓ sken ── ● léčba ── ○ lokální merge`), `D` jen upozorní. Karta repa se po novém skenu překreslí, takže skupiny nálezů odpovídají Léčbě. Hlavička karty má skóre a jeho rozpad na vlastním řádku a říká, jak se srážky skládají: strop jedné kontroly, MED a LOW dohromady nejvýš −60 a s HIGH nálezem skóre 1–39. Offline sken repa bez remote píše „repo nemá remote“ místo „offline režim“ a postup repa v náhledu přehledu má popisky, kdykoli se vejdou.

### Změněno
- **TUI: jedna klávesa, jeden význam (#219):** na přehledu, kartě repa, v Léčbě a na stránce Odeslání oprav znamená klávesa všude totéž. `p` otevře Odeslání oprav i z přehledu, filtr „jen problémová“ je na `P`. „Vyléčit a dotáhnout“ (Léčba) a „dotáhnout automaticky“ (Odeslání oprav) jsou na `D` místo `P` a `A`; `A` je všude „vybrat vše / nic“. Trvalé smazání v Úklidu se přesunulo z `D` na `X`. Staré klávesy jedno vydání fungují a ve stavovém řádku ukážou novou.

### Přidáno
- **TUI: užší terminály (#220):** do 130 sloupců se záložky zkrátí (a když je potřeba, zmizí z lišty název aplikace dřív, než zbydou jen čísla), sloupec „Další krok“ ukáže jen klávesu a první slovo místo useknutého textu a karty kroků na stránce Odeslání oprav jsou ve dvou řadách. Pod 100 sloupců je levý panel schovaný, blok „Běží a čeká“ je vpravo ve stavovém řádku a náhled pod seznamem ukazuje jen „Co s tím“. Pod 80 sloupců repo-doctor místo rozsypaného rozložení řekne, jakou šířku potřebuje, a po rozšíření okna se obrazovka vrátí sama. Snapshot testy pokrývají 80×24, 100×30 a 160×48.
- **TUI: Odeslání oprav jako cesta větve (#218):** nahoře pět karet vedle sebe – Push, PR, CI, Merge a nový krok Sync. Každá má stav, dva řádky podrobností a klávesu, aktuální krok (nebo selhaná CI) má zvýrazněný rámeček. Kontroly CI jsou tabulka se stavem, trváním a aktuálním krokem jobu (`krok 4/6 · pytest`). `⏎` rozbalí kroky jobu přímo v tabulce, souhrn je v titulku (`2 hotové · 1 běží · 0 selhalo`) a pod tabulkou je, odkud stav je. Vpravo je blok „Další krok“ (co teď, co když CI selže, jak nečekat: `D` automaticky, `L` lokální merge) a časová osa „Co se už stalo“ včetně kroků, které teprve přijdou. Po merge na hostingu nabídne Synchronizaci (`7`), která stáhne výchozí větev a obnoví soubory, které oprava přestala verzovat. Patička ukazuje jen kroky, které v daném stavu dávají smysl, stavový řádek říká, že se čeká na CI.
- **TUI: čitelný předpis v Léčbě (#217):** širší předpis má jednu položku na kontrolu: co oprava udělá, pod tím počet commitů a dotčené soubory a co zbývá ručně, vše bez ořezu. Opravy stejného souboru mají poznámku, že se složí do jednoho. Varianty opravy jsou údaj u položky („varianta 1 ze 2“) a přepínají se klávesou `v`. Pod opravami je sekce „Nejde opravit automaticky“ s důvodem u každého nálezu a blok „Co se stane“ s větví, počtem commitů, soubory a dvěma cestami dál (`⏎` jen větev, `D` až k merge). Upozornění opravy (tajemství zůstávají v historii, soubor po merge) jsou zalomená pod diffem a stavový řádek připomíná, že se nic nezmění, dokud nepotvrdíš.
- **TUI: karta repa podle toho, co s nálezem (#216):** hlavička má dva řádky – skóre s rozpadem (`proč: 2 ▲ −50  4 ◆ −36  4 ● −12`), větev, remote a viditelnost; CI, ochranu větve, alerty, otevřené PR, jazyky a poslední commit. Nálezy jsou seskupené na „✓ Opraví léčba“, „✎ Ručně“, „⚙ Nastavení hostingu“ a „· K posouzení“, u každého je krátký popis (`GitHub token · deploy.sh:2`); `alt+g` přepne na seskupení podle kategorií. Diagnóza má řádek „oprava“ a sekce „Proč to vadí“, „Co udělá léčba“ a „Co zbývá na tobě“, pod ní akce k vybranému nálezu. Patička ukazuje počet oprav a soubor vybraného nálezu. Popisy kontrol s automatickou opravou mají nové sekce „Co udělá léčba“ a „Co zbývá na tobě“ (česky i anglicky), test hlídá jejich úplnost.
- **TUI: přehled říká, co s repem dál (#215):** nový sloupec „Další krok“ odvozený ze stavu repa (`f léčba · 4 opravy, 2 tajemství ručně`, `p odeslání · PR #41 čeká na CI`, `commitni změny, pak f léčba`). Hosting a viditelnost jsou v jednom sloupci, aktivita se ukáže, jen když se další krok vejde celý. Řádek „Co teď“ počítá i větve čekající na push, PR čekající na CI a selhaná CI. Blok „Běží a čeká“ nahoře v levém panelu nahrazuje Notifikace; v užším terminálu je jako řádek nad seznamem. Filtry v levém panelu ukazují klávesy a stav (■/□). Náhled vybraného repa má vlevo „Proč tak nízké skóre“ se značkou „✓ léčba“ / „ručně“ u nálezů a vpravo „Co s tím“ s akcemi a postupem repa. Pod seznamem je napsané, kolik rep schoval filtr. Kurzor přeskakuje hlavičky skupin, sbaluje se klávesou `z`. Opravné větve se po skenu zjišťují ve vlákně jen z refů.
- **TUI: společná kostra obrazovek (#214):** nahoře trvalá lišta se záložkami a jejich čísly (`0 Přehled`, `1 Složky`, `2 Hostingy`, `3 Vzdálená`, `6 Úklid`, `7 Sync`, `5 Export`, `4 Nastavení`, `8 Nástroje`) a se stavem připojení a časem skenu. Pod ní drobečky (`Přehled › repo › Léčba`) a u repa jeho postup `✓ sken ── ● léčba ── ○ push ── ○ PR ── ○ CI ── ○ merge`, na přehledu řádek „Co teď“. Nad klávesami je stavový řádek s výsledkem poslední akce a průběhem skenu; vyskakovací hláška zůstává jen u chyb a u dlouhých textů. Patička má vlevo akce obrazovky s jednou zvýrazněnou hlavní a vpravo vždy `esc zpět`, `? nápověda`, `ctrl+p příkazy`. Nová klávesa `0` vede na přehled. V úzkém terminálu se záložky zkrátí a postup repa se zúží na značky.
- **Léčba z příkazové řádky a další opravy (#196):** `repo-doctor fix [REPO] [--only …] [--variant …]` naskenuje repo offline, vypíše náhled oprav a s `--apply` je zapíše do nové větve (stejná pravidla jako léčba v TUI, nic se nepushuje). Nově opravitelné: `committed-artifacts` (přestat verzovat + `.gitignore`, i tisíce souborů najednou), `line-endings` (`* text=auto` a převod na LF), `docker-hygiene` (`USER 65534:65534` ve finální fázi), `compose-risks` (port databáze jen na `127.0.0.1`), `dependency-bot-missing` (Dependabot na GitHubu, jinde Renovate), `lint-config-missing` (`ruff.toml`, `biome.json`) a `runtime-unpinned` (`.python-version`, `.nvmrc`). U `conflict-markers`, `broken-symlinks`, `ADD` z URL a ostatních pravidel compose popis kontroly vysvětluje, proč oprava není.
- **Kontrola `gitmodules-gitattributes` – podezřelé `.gitmodules` a `.gitattributes` (#173):** hlásí submoduly s URL začínající `-` nebo s protokolem `ext::`, se jménem či cestou s `..`, absolutní nebo vedoucí do `.git/` (HIGH), URL `file://` a `update = !příkaz` (MED) a vlastní ovladače `filter=`, `diff=` a `merge=` v `.gitattributes` (kromě `lfs` a vestavěných ovladačů gitu) – MED, když je ovladač nastavený v konfiguraci gitu, jinak LOW. Nic se neklonuje ani nespouští.
- **Bezpečnostní nastavení repa na hostingu (#172):** čtyři nové kontroly hostingu. `forge-branch-rules` zjistí, co ochrana výchozí větve skutečně vynucuje (klasická ochrana i rulesets): povolený force push a mazání (MED), chybějící povinné review a CI, obcházení správcem a nechráněné tagy (LOW). `forge-security-features` hlásí vypnuté Dependabot alerty a u veřejných rep vypnutý secret scanning a push protection. `forge-actions-settings` hlásí výchozí práva `GITHUB_TOKEN` na zápis, schvalování PR z workflow a nejslabší schvalování běhů z forků. `forge-access` hlásí deploy klíče se zápisem, webhooky přes `http`, bez ověření certifikátu nebo bez secretu a externí spolupracovníky s právem zápisu. Nastavení vidí jen správce repa – bez těchto práv se kontroly přeskočí s důvodem a dotazy se vůbec neposílají. Gitea/Forgejo a GitLab: ochrana větve a tagů, deploy klíče a webhooky, ostatní se přeskočí s důvodem. README má tabulku potřebných oprávnění.
- **Code scanning alerty:** `forge-security-alerts` počítá i otevřené alerty code scanningu na GitHubu.
- **Kontrola `unsigned-commits`:** lokálně a bez sítě hlásí nepodepsané commity na výchozí větvi a nepodepsané tagy, když repo podepisování zavedlo (část podepsaná) nebo když ho hosting vyžaduje (LOW). Podpis se neověřuje, jen se zjistí, jestli ho commit má.
- **Nová kontrola `personal-data` – vlastní osobní údaje v repu (#167):** hledá výrazy, které si určíš ve volbě `my_terms` (jméno, login, názvy strojů a serverů), v souborech i v přidaných řádcích celé historie, absolutní cesty do domovské složky (`/home/<jméno>/…`, `/Users/<jméno>/…`), GPS souřadnice v EXIF obrázků a autora v metadatech PDF a dokumentů Office. Výstup je vždy maskovaný (`n***`), závažnost MEDIUM ve veřejném repu, jinak LOW. `my_terms` jde nastavit v TUI (Nastavení) a zná ho jen globální konfigurace, ne `.repo-doctor.toml`. Metadata se čtou bez dalších knihoven a s limity velikosti.
- **Statická analýza – nová pravidla a kontroly (#170):** `python-risks` nově hlásí SQL skládané z proměnných v `execute()`, MD5/SHA-1 u hesel, modul `random` pro tokeny a hesla, `tarfile.extractall()` bez `filter=`, Jinja2 `autoescape=False`, paramiko `AutoAddPolicy`, `ssl._create_unverified_context`, natvrdo zapsaný `SECRET_KEY` a bind na `0.0.0.0` (LOW). `js-risks` hlásí CORS s `*` i s přihlašovacími údaji, JWT s algoritmem `none` a `child_process` se `shell: true`. `shell-risks` čte i skripty bez přípony podle shebangu. Nová kontrola `trojan-source` hledá ve zdrojácích řídicí znaky směru textu (MED) a neviditelné znaky (LOW), nová kontrola `code-risks` základní vzory v PHP, Go, Javě/Kotlinu, Ruby a C# (vstřikování příkazů, vypnuté TLS, `eval`, `unserialize`). Vše bez cizích nástrojů, Python přes `ast`, ostatní lineárními regexy.
- **ci-security kontroluje i workflow z výchozí větve (#174):** když jsi na jiné větvi, projdou se i workflow z výchozí větve (přednostně `origin/main`), která se od pracovního stromu liší – `pull_request_target`, `workflow_run` nebo `schedule` je spouštějí právě v té podobě. Nález začíná „na výchozí větvi main:“, oprava se k němu nenabízí. Ostatní souborové kontroly (závislosti, statická analýza) dál hodnotí jen aktuální checkout; tajemství na všech větvích hledá `secrets-history`.
- **Kontrola `autorun-files` – soubory, které spustí kód při otevření repa (#160):** hlásí úlohy VS Code s `runOn: folderOpen`, rizikové volby v `.vscode/settings.json` (cesty k programům, prostředí terminálu, vypnutá ochrana), příkazy dev containeru (`initializeCommand` běží na hostiteli), `.envrc` pro direnv, hooky a `statusLine` v `.claude/settings.json` a příkazy MCP serverů v `.mcp.json` (MED). Instrukce pro AI asistenty (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`…) ukáže informativně (LOW). Soubory se jen čtou, nic se nespouští; zpráva ukazuje zkrácený příkaz bez přihlašovacích údajů a tajemství.
- **ci-security hlídá další vzory zneužití GitHub Actions (#168):** `curl … | sh` v krocích `run:`, zápis nedůvěryhodných proměnných do `GITHUB_ENV`, `GITHUB_PATH` a `GITHUB_OUTPUT`, `secrets: inherit` u volaného workflow z cizího repa, nepřipnuté volané (reusable) workflow, `actions/checkout` bez `persist-credentials: false` u workflow nad cizím kódem nebo s nahráváním artefaktů, image bez digestu v `container:`, `services:` a `docker://`, stahování artefaktů ve `workflow_run` bez ověření původu, checkout kódu z PR u `issue_comment` a `dependabot.yml` bez ekosystému `github-actions`.
- **ci-security kontroluje i GitLab CI, Woodpecker a Drone (#165):** u `.gitlab-ci.yml` (včetně lokálních `include:`) hlásí image bez tagu nebo s `:latest`, `include:` z cizího projektu, URL nebo komponenty bez připnuté verze, tajemství vypisovaná do logu, `curl | sh` a proměnné ovládané autorem MR (`CI_MERGE_REQUEST_TITLE`, `CI_COMMIT_MESSAGE` …) vložené do skriptu bez uvozovek. U `.woodpecker.yml`, `.woodpecker/` a `.drone.yml` nepřipnuté image a pluginy, `privileged: true` a `curl | sh`.
- **Zranitelné a kompromitované verze akcí:** `deps-vulnerable` se v tomtéž dotazu na OSV.dev ptá i na akce z workflow (ekosystém GitHub Actions) a hlásí třeba `tj-actions/changed-files@v45`. Tag řady (`@v45`) se hlásí jen tehdy, když oprava v téže řadě nevyšla.
- **`env-committed` zná víc citlivých souborů (#164):** nově hlásí `.pypirc`, `.aws/credentials`, `.npmrc` s tokenem (`_authToken`, `_auth`; odkaz `${NPM_TOKEN}` nevadí), `.docker/config.json` s položkou `auth`, konfigurace WireGuardu s `PrivateKey`, kubeconfig (`kubeconfig`, `*.kubeconfig`, `.kube/config`), historii shellu (`.bash_history`, `.zsh_history`, MEDIUM) a databáze a dumpy nad prahem velikosti (`*.sqlite`, `*.db`, `*.dump` od 64 kB jako MEDIUM, `*.sql` od 1 MB jako LOW; `migrations/` a `schema/` ne). Stav Terraformu (`*.tfstate`, `*.tfstate.backup`) a kubeconfig se hlásí v každém repu, ne jen ve veřejném – tajemství v nich jsou vždy v čistém textu. Oprava přidá do `.gitignore` u jednoznačných typů obecný vzor (`*.tfstate`, `*.kdbx`, `.pypirc`…), aby se další takový soubor do gitu nedostal.
- **Kontrola `iac-risks` – Kubernetes, Terraform a Ansible (#171):** manifesty Kubernetes (poznané podle `apiVersion` a `kind`, Helm šablony po řádcích) s `privileged`, `hostPath`, `hostNetwork`, `hostPID` (MED), během pod rootem a bez `resources.limits` (LOW); Terraform se vstupem z `0.0.0.0/0`, veřejnými buckety (MED) a tajemstvím ve výchozí hodnotě proměnné (HIGH); Ansible s heslem mimo vault (MED) a úlohou s heslem bez `no_log` (LOW). Jen čtení, YAML s limity proti zlomyslnému vstupu.
- **`compose-risks` a `docker-hygiene` hlídají víc (#171):** Compose nově hlásí heslo v `environment:` (HIGH), `pid: host`, `seccomp:unconfined`, připojený kořen hostitele (MED) a image bez tagu (LOW); Dockerfile `chmod 777`, `EXPOSE 22` (LOW) a stahování bez ověření certifikátu (`curl -k`, `--no-check-certificate`). Hluboce vnořený YAML se v Compose nově přeskočí místo pomalého parsování.
- **Skener tajemství zná další poskytovatele (#162):** bez `gitleaks` vestavěná pravidla nově najdou klíče Stripe (`sk_live_`, `rk_live_`), Google API a servisních účtů Google Cloud, Azure (storage klíč a connection string), DigitalOcean, npm (`npm_…` i `_authToken` v `.npmrc`), PyPI, Slack `xapp-`, Discord (token bota a webhook), Telegram, SendGrid, Twilio, Mailgun, Tailscale, Hugging Face, privátní klíče age a přihlašovací údaje `auth` v `.docker/config.json`. Filtr zjevně vymyšlených hodnot platí i pro ně.
- **Kontrola `git-config-risks` – rizikové nastavení lokálního `.git/config` a aktivní hooky (#161):** repo-doctor tyto volby při svých voláních gitu neutralizuje, ale běžný `git` je použije. Nově hlásí heslo nebo token v URL remotu (HIGH, URL vždy bez přihlašovací části), `http.sslVerify = false`, volby spouštějící příkazy v lokální konfiguraci (`core.fsmonitor`, `core.sshCommand`, `core.pager`, `core.editor`, filtry, `diff`/`merge` ovladače, `credential.helper`) a `credential.helper = store` (MED), `core.hooksPath` a aktivní hooky v `.git/hooks`, které nenainstaloval repo-doctor, pre-commit ani git-lfs (LOW). Konfigurace se jen čte; u repa jen na hostingu se kontrola přeskočí.
- **Kontrola `supply-chain` – rizika dodavatelského řetězce (#169):** hlásí dependency confusion (`--extra-index-url` v `requirements` a `pip.conf`, `index-strategy = "unsafe-…"` u uv, neskopované balíčky z privátního npm registru), podvržený lockfile (`resolved` v `package-lock.json` / `yarn.lock` mimo oficiální registr i registry z `.npmrc`, chybějící `integrity`, `uv.lock` s neuvedeným indexem), registr přes `http://`, `requirements*.txt` bez hashů (LOW), commitnuté spustitelné binárky (`.jar`, `.so`, `.dll`, `.exe` … mimo testovací data a wrappery Gradle/Maven) a `curl | sh` v `Makefile` a `package.json`.
- **Základní image a jazyk bez podpory:** `docker-hygiene` nově hlásí `FROM` s tagem bez digestu (LOW), základní image bez bezpečnostních aktualizací (`python:3.8`, `node:16`, `ubuntu:18.04`, `debian:buster` …) a `RUN curl … | sh`; `runtime-unpinned` hlásí připnutou verzi Pythonu nebo Node.js bez podpory (`.python-version`, `.nvmrc`, `engines` …). Data o konci podpory jsou přibalená (`data/eol.json`) a fungují offline.
- **Škodlivé balíčky jsou vždy HIGH:** záznamy OSV `MAL-…` hlásí `deps-vulnerable` jako HIGH, i když OSV uvádí nižší závažnost nebo podrobnosti nejdou stáhnout.
- **Závislosti v dalších ekosystémech (#166):** `deps-vulnerable` a SBOM nově čtou `composer.lock` (Packagist), `gradle.lockfile`, `gradle/libs.versions.toml` a `pom.xml` s pevnou verzí (Maven), `Gemfile.lock` (RubyGems), `packages.lock.json` (NuGet), `Pipfile.lock`, `bun.lock` a `pubspec.lock` (Pub) a ptají se na ně OSV.dev. `deps-lockfile-missing` hlásí chybějící `Pipfile.lock` a u aplikací `composer.lock`, `Gemfile.lock` a `pubspec.lock`; `deps-lock-drift` porovnává i `Pipfile`, `composer.json`, `Gemfile`, `pubspec.yaml` a `bun.lock`; `dependency-bot-missing` zná manifesty PHP, Ruby, JVM, .NET a Dartu. Zastaralé verze, licence a opuštěné balíčky zůstávají jen u PyPI a npm (licence i u crates.io) – nové ekosystémy se v nich tiše vynechají.
- **Skener tajemství vidí i místa, která dřív přeskakoval (#163):** zprávy commitů a anotace tagů, všechny stashe (i nesledované soubory z `git stash -u`), commity mimo větve – v reflogu po `commit --amend` nebo smazané větvi i úplně nedosažitelné – a buňky Jupyter notebooků (zdroj i výstupy) a hlavičky `Authorization` a cookies v záznamech `.har`. V testovacích fixturách (`fixtures/`, `testdata/`, `__snapshots__/`) se dřív nehlásilo nic, nově se tam hlásí tajemství s jednoznačným formátem (privátní klíč, tokeny poskytovatelů); obecná pravidla se tam dál vynechávají. Archivy a soubory nad limit velikosti, které skener neprohledá, ohlásí jako nekompletní sken.

### Změněno
- **Skóre odliší vážný problém od drobností (#197):** repo s HIGH nálezem (tajemství, zranitelnost…) má skóre 1–39, repo jen s MED/LOW nálezy 40–100. Srážky za MED a LOW se sčítají se zpomalením, takže ani mnoho drobností repo pod 40 nesrazí; dřív měla skutečná repa bez jediného HIGH 19–26 bodů. `no-remote` je u repa s méně než 20 commity LOW (dřív vždy MED), `gitignore-incomplete` je MEDIUM jen tehdy, když v pracovním stromu opravdu leží neignorovaný `.env`, a `dist/` se u Pythonu vyžaduje jen u balíčku (`[build-system]` nebo `setup.py`).
- **Neúplný sken bezpečnostní kontroly je MEDIUM (#174):** když sken tajemství nestihne časový limit nebo nemůže projít archivy a velké soubory, nález `scan-incomplete` má závažnost MEDIUM v kategorii Bezpečnost (dřív LOW v Údržbě) a v přehledu je u názvu repa text „neúplný sken“. Repo bez nálezů s neúplným skenem tak nevypadá jako čisté. Neúplnost jen ve výpisu (statická analýza nad 50 nálezů, `email-exposure`) a u velkých souborů v historii zůstává LOW.
- **Sloupec s počtem commitů za 30 dní se jmenuje POSLEDNÍ MĚSÍC** (anglicky LAST MONTH) místo nesrozumitelného „30 D“.

### Opraveno
- **Drobnosti z opakované kontroly (#213):** s `gitleaks` se klasický token `ghp_…` už nehlásí jako „GitHub fine-grained token“ (názvy pravidel gitleaks se překládají výslovnou tabulkou) a v `.env` se hlásí i heslo v connection stringu, `.npmrc` s tokenem a `auth` Dockeru – tato pravidla gitleaks nemá, doplní je vestavěný skener. Léčba při skládání oprav `.gitignore` vynechá vzor, který už pokrývá jiný řádek (`.env` a `/.env`). Patička reportu (Markdown i HTML) zmiňuje i `repo-doctor fix`.
- **Stav CI na GitHubu s fine-grained tokenem (#200):** fine-grained token nesmí číst check-runs nikdy (GitHub je povoluje jen GitHub Apps), takže u soukromého repa byl stav CI vždy neznámý a merge se nenabízel. Teď se stav vezme z běhů Actions (`actions/runs?head_sha=`) a z commit statusů; neznámý je až tehdy, když nejde přečíst nic. Stránka Odeslání oprav, workflow „vyléčit a dotáhnout“ i prázdný pohled průběhu CI (`v`) říkají, které oprávnění chybí, a `forges test` varuje, když token nesmí číst běhy Actions. README uvádí v minimálních oprávněních i *Commit statuses*.
- **Šablony léčby (#197):** README radí instalační příkaz podle správce balíčků v repu (`pip install -r requirements.txt`, `poetry install`, `pnpm install`…), ne vždy `uv sync`. Vygenerovaný `.pre-commit-config.yaml` a workflow CI mají akce i hooky připnuté na commit SHA s verzí v komentáři, jak to `ci-security` vyžaduje. `js-risks` najde `child_process.exec("ls " + x)` a `exec("…".concat(x))`. Popis kontroly `deps-unpinned` vysvětluje, proč se rozsah `>=` v `requirements.txt` nehlásí.
- **Jedno tajemství = jeden nález (#195):** tajemství, které je stále v souboru, už nehlásí zvlášť i `secrets-history` – nález `secrets-tree` místo toho uvede, od kterého commitu je v historii (`in_history_since`). Nález jiné kontroly, který popisuje totéž tajemství na stejném řádku (`ENV`/`ARG` v Dockerfile u `docker-hygiene`, tajemství v proměnné Terraformu či heslo mimo vault u `iac-risks`, `SECRET_KEY` u `python-risks`), se sloučí do nálezu ve stromu (`also_reported_by`), takže počet HIGH nálezů i skóre odpovídají skutečným problémům. Slučuje se až po allowlistu, otisky se nemění a stávající záznamy platí dál.
- **Léčba `env-committed` už po merge nesmaže `.env` z disku (#198):** commit, který soubor přestává verzovat, ho při fast-forwardu z disku smaže. Lokální merge (TUI i `publish merge-local`), Synchronizace (TUI i `sync`) a MCP `sync_ff` takové soubory (smazané z gitu a zároveň ignorované) hned po fast-forwardu vrátí z původního commitu – jako neverzované, s právy jen pro vlastníka, nikdy přes existující soubor – a dialog je předem vyjmenuje. Text opravy říká pravdivě, co se stane, a commit i popis PR obsahují příkaz `git show <commit>:.env > .env` pro obnovu po merge jinými nástroji.
- **Drobnosti v TUI (#199):** léčba v patičce i v potvrzení počítá jen commity, které opravdu vzniknou (oprava, která nic nezmění, se nepočítá), a texty o počtu commitů jsou bez chybného skloňování po předložce. Po léčbě se rovnou otevře Odeslání oprav. Hlavička Odeslání oprav počítá commity navíc proti výchozí větvi. Na kartě repa bez remote stojí „repo nemá remote“ a v diagnóze se delší názvy polí (`fixed_in`) oddělí od hodnoty. `g`/`G` na přehledu skočí na první/poslední repo, ne na hlavičku skupiny. Nálezy z gitleaks mají české názvy pravidel jako vestavěný skener a poznámka „Ostatní nálezy ci-security je potřeba opravit ručně“ se ukáže, jen když nějaké opravitelné opravdu zbyly.
- **Léčba: opravitelný nález bez opravy má důvod (#201):** nález se značkou „✓ opravitelné“, pro který léčba opravu neudělala (např. `deps-vulnerable`, kdy opravená verze je o major výš a rodičovský balíček vyžaduje starou řadu), dřív skončil na obrazovce „Žádné automaticky opravitelné nálezy“. Nově je v seznamu léčby jako „✗ … nejde opravit“ s důvodem, nepočítá se mezi opravitelné a v přehledu i na kartě repa značku ztratí. `email-exposure` s už nastavenou noreply adresou a `prepush-guard` s vlastním hookem nebo `.pre-commit-config.yaml`, kam blok nejde bezpečně připojit, značku „opravitelné“ nedostanou vůbec. MCP `fix_branch` v takovém případě vrátí důvod. Pole `fixable` v JSON reportu má popis v schématu.
- **Léčba: opravy stejného souboru se skládají (#192):** při výběru `env-committed` a `gitignore-missing` zároveň se oprava `gitignore-missing` ztratila (`.gitignore` založený první opravou měl jen citlivé soubory). Nově se `create` nad souborem, který založila dřívější oprava ve stejné větvi, složí: ignore soubory dostanou chybějící řádky a `.pre-commit-config.yaml` od `precommit-missing` a `prepush-guard` obsahuje obě sady hooků, v libovolném pořadí. Vybraná oprava, která nic nezměnila, se ve výsledku léčby vypíše („Beze změny, soubor už je v pořádku: …“) – v TUI, ve workflow „vyléčit a dotáhnout“ i v MCP.
- **Nenaparsovatelné soubory už nevypadají čistě (#191):** `python-risks` dřív soubor s konfliktními značkami nebo překlepem tiše přeskočil, i když obsahoval `eval`, `shell=True` nebo `verify=False`. Nově takový soubor projde záložní hledání nejhorších vzorů po řádcích a ohlásí se jako `scan-incomplete` (část „unparsable“, se seznamem souborů). Šablony (`{{ … }}`, cookiecutter) se přeskakují bez nálezu, Python 2 projde jen záložní hledání. Neplatný YAML hlásí stejně `compose-risks`, `ci-security` (workflow, GitLab CI, Woodpecker, Drone) a `iac-risks` (manifesty Kubernetes a soubory Ansible).
- **Useknuté anglické překlady (#194):** hlášky `broken-symlinks` a `broken-links` v angličtině končily před cílem odkazu („The symlink points to “). Příčinou byla neescapovaná uvozovka v `locale/en.po`: parser vzal jen text do ní a `i18n_tools` pak zbytek zahodil. `i18n_tools` nově soubor s takovým řádkem odmítne přepsat a `--check` ho ohlásí. Test hlídá, že každý překlad má stejné proměnné `{…}` jako originál (výjimky jsou vyjmenované). Hlášky `uncommitted` a `line-endings` už neskloňují podle čísla špatně („1 nesledovaných souborů“, „1 file use CRLF“).
- **Sken tajemství s nainstalovaným `gitleaks` (#193):** soubory nad `limits.max_file_kb` se nově hlásí jako nekompletní sken i s `gitleaks` (dostane limit `--max-target-megabytes`) a tajemství ve stashi se hlásí jako stash, ne jako commit z větve. Testy dávají stejný výsledek s `gitleaks` v `PATH` i bez něj a větev s `gitleaks` má vlastní testy. Volba `hide_fake_secrets` mění jen nálezy z `gitleaks` (vestavěná pravidla vymyšlené hodnoty za tajemství nepovažují) a popis kontrol to nově uvádí.
- **Posuvník přehledu překrýval poslední sloupec:** tabulka triáže končí před posuvníkem s mezerou, čísla ani oddělovače skupin pod ním už nejsou.

## [0.4.7] – 2026-12-13

### Změněno
- **Přehled ukazuje, jaký problém hosting má:** horní lišta místo „⚠ problémy hostingů: GH (Hostingy, 2)“ vypíše samotný problém, např. „⚠ GitHub: hosting nezná repo … – 1 repo (nekdo/proj)“, a počet dalších. Nesrozumitelná klávesa v závorce zmizela; upozornění po skenu píše „klávesa 2“.
- **Sloupec VIDITELNOST v přehledu:** mezi HOSTING a AKTIVITA je nový sloupec s textem veřejné / soukromé / neznámá (hosting ji nevrátil) / — (repo bez hostingu). Nahrazuje nevysvětlené ikonky ◉ a ○ před názvem hostingu.
- **Název platformy místo zkratky:** sloupec HOSTING, levý panel i seskupení podle hostingu ukazují GitHub, Forgejo, Gitea nebo GitLab místo názvu z konfigurace (např. „GH“). Jsou-li připojené dva hostingy stejného typu, zůstane jejich název z konfigurace, aby šly rozlišit.
- **AKTIVITA místo grafu tepu:** sloupec TEP · 30 DNÍ, „tep“ v horní liště i v detailu repa byly grafy s měřítkem relativním k jednomu repu – nedaly se porovnat, nebylo z nich vyčíst žádné číslo a malá aktivita splývala s žádnou. Sloupec AKTIVITA nově ukazuje stáří posledního commitu (dnes, včera, před 6 d, před 3 týd, před 5 měs) a počet commitů za 30 dní; repo nad limitem „bez tepu“ je zvýrazněné. Horní lišta ukazuje „aktivní 8/23 · bez tepu 4“, detail repa poslední commit a počet commitů za 30 dní. Řazení „aktivita“ dává nahoru repa s nejčerstvějším commitem.

### Opraveno
- **Hlavička tabulky v přehledu byla posunutá o znak doprava** proti řádkům, takže názvy sloupců nestály nad hodnotami.
- **Varování pacmanu „directory permissions differ … filesystem: 755 package: 755“ při instalaci a aktualizaci na Archu:** nfpm 2.47 zapisoval do balíčku `.pkg.tar.zst` u adresářů i příznak adresáře z Go (`os.ModeDir`) a pacman pak u každého adresáře hlásil rozdílná práva, i když se nelišila. Balíčky se nově sestavují nástrojem nfpm 2.49.2, který adresáře zapisuje správně.

## [0.4.6] – 2026-12-12

### Opraveno
- **Repa jen na hostingu se na Archu nestáhla:** sestavená aplikace předávala gitu a všem dalším programům `LD_LIBRARY_PATH` se svými přibalenými knihovnami. Shell, který git spouští pro přihlášení (credential helper, SSH), pak dostal starou `libreadline` ze sestavení místo systémové a na systému s novější verzí (bash 5.3 na Archu) spadl (`undefined symbol: rl_trim_arg_from_keyseq`), takže se žádné repo z hostingu nenaklonovalo. Podprocesy nově dostávají původní `LD_LIBRARY_PATH` uživatele.
- **Sloupec GIT v přehledu byl příliš úzký:** stav jako `jen na hostingu` nebo `~3 ↑2 bez remote` se zkracoval a nešel přečíst. Sloupec je nově dvakrát širší (20 znaků); na úzkém terminálu přehled jako dřív nejdřív schová TEP a HOSTING.
- **gitleaks hlásil testovací data jako tajemství:** vymyšlené hodnoty v testech se nově skládají až za běhu a výskyty ve starší historii jsou vyjmenované v `.gitleaksignore`, takže sken repa samotného nehlásí falešná tajemství.

## [0.4.5] – 2026-12-04

### Přidáno
- **Sken rep, která jsou jen na hostingu (#144):** sken dosud procházel jen lokální klony – repa na GitHubu, Forgeju nebo GitLabu bez lokálního klonu neviděl, i když k nim měl token. Nově je naklonuje do mezipaměti (`~/.cache/repo-doctor/mirrors/`), další sken jen stáhne novinky, a projdou stejnými kontrolami jako lokální klon kromě těch o lokální práci. V TUI i reportech jsou označená „jen na hostingu“, léčba, synchronizace, úklid ani push se u nich nenabízejí. Nastavení u hostingu: `scan_remote` (výchozí zapnuto), `scan_forks` (výchozí vypnuto), `scan_max_mb` (výchozí 500); `repo-doctor scan --local-only` je vynechá. Klonuje se SSH klíčem nebo credential helperem, token hostingu se gitu nepředává.

### Změněno
- **Týdenní aktualizace závislostí** vytváří commit přes API GitHubu (podepsaný) a dokumentuje, že pro založení PR musí mít GitHub Actions povolené zakládat PR.

### Opraveno
- **Problémy hostingů byly v aplikaci neviditelné:** obrazovka Hostingy hlásila „✓ vidí N repozitářů“, i když hosting k části rep odmítl přístup (např. organizace nepovolí fine-grained token s dlouhou platností) nebo se repa jen z hostingu nepodařilo stáhnout; TUI ukázalo jen počet upozornění bez textu. Sken nově sbírá problémy podle hostingu (nedostupný hosting, odmítnutý přístup i s důvodem od hostingu, neznámé repo, nestažitelné repo, repo nad limitem velikosti) – obrazovka Hostingy je ukáže u daného hostingu, horní lišta přehledu na ně odkáže a po skenu vyskočí upozornění.
- **Sken hostingu „k repu nemá token přístup“ bez důvodu (#144):** GitHub vrací v těle 403 vysvětlení (např. organizace odmítá fine-grained token s platností delší než 366 dní), repo-doctor ho ale zahodil. Důvod od hostingu je nově ve zprávě nálezu `forge-unknown-remote` i v přeskočených kontrolách hostingu; dokumentace kontroly popisuje omezení fine-grained tokenů.
- **Relativní složka v konfiguraci (#144):** `[[roots]] path = "projekty"` se vyhodnocovala vůči adresáři, odkud se repo-doctor spustil – odjinud než z domova se nenašlo žádné repo, a tedy ani nic na hostingu. Relativní cesta je nově vůči domovu; formuláře TUI a argumenty příkazové řádky ukládají absolutní cestu (domov jako `~`).

## [0.4.4] – 2026-11-30

### Přidáno
- **Token hostingu v souboru s právy 600** (`token_source = "file"`, `~/.config/repo-doctor/tokens/<název>`): na serveru bez klíčenky (Secret Service) jde token vložit přímo ve formuláři hostingu. Nejde-li uložit do klíčenky, token se automaticky uloží do souboru, zdroj se přepne na `file` a TUI to oznámí. Soubor se smaže spolu s hostingem; čtení odmítne soubor s širšími právy než 600.

## [0.4.3] – 2026-11-25

### Přidáno
- **Týdenní kontrola aktualizací:** workflow `dependency-updates.yml` každé pondělí přegeneruje zámky závislostí, ověří je a otevře PR; akce GitHub Actions hlídá Dependabot.

### Změněno
- Aktualizace zamčených závislostí (`requirements-dev.txt`, `requirements-build.txt`; mj. typer 0.29, pydantic 2.14.4, pyyaml 6.0.4, syrupy 7, pytest-asyncio 1.5) a akcí GitHub Actions (checkout 7, setup-python 7, upload-artifact 7.0.2, download-artifact 8.0.2).

### Opraveno
- **Karta repa po zavření editoru drží kurzor u nálezu (#135):** oprava z #127 pamatovala jen vybraný nález, ale zvýrazněný řádek stromu po překreslení skočil úplně nahoru. Kurzor se nově vrací na stejný nález (a po otevření karty stojí na prvním nálezu, ne na hlavičce kategorie).
- **Aplikace se při skenu sekla (#134):** token hostingu z klíčenky (nebo `token_cmd`) se získával na vlákně UI a blokoval ho na sekundy i déle. Nově se hostingy připojují mimo event loop.

## [0.4.2] – 2026-11-11

### Přidáno
- **Balíček pro Arch Linux:** vydání nově obsahuje `repo-doctor-VERZE-1-x86_64.pkg.tar.zst` pro pacman repozitář
  Icenux (`https://icenux.github.io/icenux/arch/$arch`). Instalace i aktualizace běží přes `pacman`; AUR
  (`repo-doctor-bin`) zůstává. Release workflow ho zkouší nainstalovat v kontejneru Arch Linuxu.

### Opraveno
- **Falešné nálezy tajemství od gitleaksu:** s nainstalovaným `gitleaks` se hlásily i zjevně vymyšlené hodnoty
  (`sk_live_AbCdEf…`, `glpat-AbCdEf…`, `AIzaSyA-1234…`, `api_key: 9f8e7d…`), které vestavěný skener zahazoval.
  Stejný filtr se teď použije i na nálezy gitleaksu (jen tvar hodnoty: řady, střídavé řady, periody, zkrácené
  příklady; skutečné slabé heslo jako `Company123456` a privátní klíče se hlásí dál). Report ukazuje počet skrytých
  hodnot, vypnout filtr jde volbou `hide_fake_secrets = false` (jen v globální konfiguraci).
- **Zastaralé texty v aplikaci a README:** obrazovka Hostingy už netvrdí, že repo-doctor na hostingu nic nemění
  (PR/MR a merge z Odeslání oprav zapisují, po potvrzení). Nápověda Nastavení nezmiňuje zrušený vzhled.
  README už neuvádí zrušenou klávesu `b` pro levý panel (panel se zobrazí od šířky 100 sloupců).
- **Repo card keeps the selected finding after the editor closes (#127):** redrawing the card on resize or
  theme change always selected the first finding and expanded every category. It now remembers the selected
  finding (by fingerprint) and which categories are collapsed.
- **Settings no longer freeze or burn CPU (#126):** the `*:focus`, `*:hover` and `*:focus-within` CSS rules made
  Textual recompute the styles of the whole screen on every focus change and mouse move (~290 recalculations
  per tab press). They were replaced by targeted selectors.
- **MCP server sees the allowlist and app scans without a restart (#128):** the long-running server now watches
  `config.toml` and the last scan result and reloads them when the app (TUI) changes them; an invalid,
  half-written config keeps the last valid settings.

## [0.4.1] – 2026-11-07

### Změněno
- **Triáž podle nejzávažnějšího nálezu (#73):** přehled ukazuje všechna repa ve skupinách HIGH / MED / LOW /
  BEZ NÁLEZŮ. Skupina „Bez tepu“ zrušena, tep je jen sloupec vpravo a v hlavičce. Barva skóre odpovídá skupině.
  V JSON reportu má `repos[].band` nové hodnoty (`high`, `medium`, `low`, `none`, `unchecked`), `schema_version` je 2.
- **MCP vidí jen sledované složky (#38):** `[mcp] restrict_to_roots` (výchozí zapnuto) zavírá `scan` repa podle
  libovolné cesty a skrývá v nástrojích repa mimo sledované složky. Dřívější chování vrátí `false`.
- **UI (#89):** jediné téma s černým pozadím a zelenými (`#00aa00`) obrysy a texty; zrušen přepínač
  světlého/tmavého tématu (`t`) i volba Vzhled v Nastavení. Přehled už při návratu do okna nešedne.
  Zrušena klávesa `b` pro skrytí levého panelu (panel se dál sám schová na úzkém terminálu).
  Animace průběhu skenu se děje jen v pravé, dosud nevyplněné části pruhu. Spodní lišta přehledu
  ukazuje i Nastavení. Klíče `ui.theme` a `ui.show_sidebar` ve starých konfiguracích se ignorují.

### Přidáno
- **Nastavení MCP serveru v TUI (#38):** v Nastavení (`4`) je sekce „MCP server pro AI asistenty“ – síť
  (`[mcp] network`), omezení na sledované složky (`restrict_to_roots`), jednotlivé zápisy (`writes`) a tlačítka
  pro zkopírování připojení do Claude Code / Claude Desktop. Nápověda a `repo-doctor mcp --help` říkají, kde
  se MCP nastavuje.
- **Zápisy přes MCP (#38), vypnuté ve výchozím stavu:** `fix_branch` (opravná větev), `allowlist_add`,
  `sync_ff` (jen fast-forward) a `publish_fix` (push opravné větve + PR/MR). Každý se zapíná zvlášť, vypnutý
  se vůbec neregistruje, bez `confirm=true` vrací jen náhled; nikdy force, merge ani zápis mimo sledované složky.
- **Vyléčit a dotáhnout do mergi (#70):** v léčbě `P` místo `⏎` vyléčí vybrané problémy repa a na pozadí
  aplikace dotáhne push → PR → čekání na CI → merge, a to **jen po zelené CI**. Při chybě CI, nespuštěné CI,
  konfliktu nebo odmítnutí hostingu se workflow zastaví; větev i PR zůstanou a `A` na stránce Odeslání
  naváže tam, kde skončilo. Hosting se ověří dřív než vznikne větev.
- **Blok Notifikace na přehledu (#70):** pod složkami v levém panelu běžící workflow a posledních pět
  událostí léčby (uložené v `inbox.json`); `⏎` / klik otevře stránku Odeslání daného repa, `N` označí vše
  jako přečtené. Chyba workflow přijde i jako desktopové upozornění.
- **Oprava zranitelných závislostí přímo v repo-doctoru (#71):** léčba (`f`) přepíše zranitelnou
  závislost v `uv.lock` / `package-lock.json` na nejnižší opravenou verzi podle OSV a uloží ji do nové
  větve. Nepotřebuje `uv`, `npm` ani jiný program: verzi, odkaz a hash bere z PyPI / npm registru
  a lockfile upraví čistě v Pythonu (výstup je shodný s tím, co by vytvořil `uv`, resp. `npm`).
  Oprava je opatrná – když by se musel znovu řešit strom závislostí, nenabídne se a zůstane ruční postup.
- Test `tests/test_no_external_tools.py` hlídá, že repo-doctor nevyžaduje ani nespouští další programy
  (stačí git); volitelné jsou vyjmenované.
- **Průběh CI jako graf jobů (#83):** na stránce Odeslání oprav přepne `v` tabulku kontrol na graf
  po vzoru GitHub Actions – joby ve sloupcích podle závislostí, spojnice, ikony a barvy podle stavu
  (běžící se točí), doba trvání a po `⏎` kroky jobu. GitHub: joby s kroky z API a `needs` z workflow na
  commitu PR; GitLab: joby po stages; Gitea/Forgejo: plochý seznam commit statusů.
- **Stránka Odeslání oprav (#69):** push, PR/MR, merge a lokální merge mají vlastní stránku
  (`p` na kartě repa; klávesy `P`, `C`, `M`, `L`, `U` se přesunuly z karty na ni). Ukazuje celou cestu
  opravné větve – push → PR/MR → CI → merge – a u každého kroku další klávesu. U PR vypíše
  **jednotlivé kontroly CI** (GitHub check runs a statusy, GitLab joby pipeline, statusy
  Gitea/Forgejo) a důvod, proč merge zatím nejde. Dokud CI běží, stránka se každých 20 s sama
  obnovuje, `ctrl+r` ji načte hned, `w` otevře PR/MR na webu a `⏎` na řádku CI detail kontroly.

### Opraveno
- **Nápověda k `allow_http_hosts` (#68):** hláška u `http://` hostingu už neposílá na neexistující „Nastavení, 7“,
  ale uvádí klávesu Nastavení z aktuálního mapování, název pole „Hosty s povoleným nešifrovaným http
  (allow_http_hosts)“ a hodnotu k vložení (jen host, bez portu a bez `http://`). Stejný text používá i chyba
  gitu u `http://` remotu. Dialogy *Přidat hosting* a *Upravit hosting* na obrazovce Hostingy nově nabídnou
  povolení http pro host na místě (dřív jen průvodce). Pole v Nastavení nese `allow_http_hosts` a příklad s IP.
- **Dialog sledované složky (závod při hledání návrhu hloubky):** pozdní výsledek pro rozepsanou cestu už
  nepřepíše návrh hloubky pro cestu celou (na pomalém běhu CI padal `test_folders_crud`).
- **Falešné nálezy tajemství u testovacích hodnot (#90):** filtr „zjevně vymyšlená hodnota“ už nezřeďuje
  řadu znaků pevným prefixem klíče. Hodnoty typu `sk-ant-api03-AbCdEfGh…`, `glpat-AbCd…` či
  `xoxb-1234567890-abcdefghij` v testech se proto přestanou hlásit jako tajemství.
- **Bez `uv` ve vývoji, CI i vydání (#86):** zámky jsou `requirements-dev.txt` a `requirements-build.txt` s hashi
  (`pip install --require-hashes`), CI a sestavení běží přes `pip`, `uv.lock` je pryč. `dev` a `build` jsou
  `[project.optional-dependencies]`. Šablona CI pro Python generuje `pip` místo `uv`. Podpora `uv.lock`
  v cizích projektech zůstává.
- **CI na Node.js 24 (#86):** `actions/checkout` v6.1.0 a `actions/setup-python` v6 (dřív v4 na Node 20),
  také v šablonách CI, které repo-doctor generuje.
- Falešné nálezy tajemství (#74): zjevně vymyšlené hodnoty z dokumentace a testů (`sk-abc...xyz`,
  `123...`, `1234567890abcdef`, `abcdefgh…`, `zyxwvut…`, `zxyxzxyx…`) se už nehlásí. Skener je pozná
  podle výpustky `...`, řady 6 a více po sobě jdoucích znaků a krátce se opakujícího vzoru.

### Odstraněno
- Přechodný job `pages` ve `release.yml` a `packaging/repo.sh`: starý samostatný repozitář repo-doctoru
  se už neplní, balíčky se publikují jen přes Icenux.

## [0.4.0] – 2026-11-01

### Změněno
- **Tag vydání je číslo verze bez `v`** (`0.4.0`, ne `v0.4.0`): `release.yml` se spouští tagem začínajícím číslicí a
  kontroluje, že se tag přesně shoduje s verzí v `pyproject.toml`. Starší tagy `v0.x.y` zůstávají.
- **Repozitář balíčků je teď společný Icenux** (`luquas95.github.io/icenux`), ne samostatný
  repozitář repo-doctoru. Balíček `.deb`/`.rpm` při aktualizaci sám přepne zdroj a starý
  smaže; nic dělat nemusíš. Po `apt remove` zdroj Icenux zůstane (patří všem aplikacím).

### Přidáno
- **Hygiena stromu a historie (#34, 1/4):** sedm nových kontrol, které nepotřebují síť
  a nespouštějí žádný kód z repa: `conflict-markers` (nevyřešené značky konfliktu),
  `committed-artifacts` (`node_modules`, `__pycache__`, `.venv`, `*.pyc`, `.DS_Store`…
  v gitu), `broken-symlinks` (existence cíle se bere z indexu, symlinky mířící mimo repo se jen hlásí), `case-collisions` (cesty lišící se jen velikostí písmen),
  `line-endings` (smíšené LF/CRLF a chybějící pravidlo v `.gitattributes`),
  `submodule-state` (submodul bez záznamu v `.gitmodules`, zbylý záznam, nestažený submodul,
  `http://` / `git://` adresa) a `lfs-not-applied` (soubor určený pro Git LFS uložený celý v gitu).
  Do `gitwrap.Git` přibyly `ls_files_stage()` a `ls_files_eol()`.
- **Kvalita a zdraví projektu (#34, 2/4):** sedm dalších kontrol čistě ze souborů, nic se
  nespouští: `tests-missing` (kód bez testů), `tests-not-in-ci` (testy existují, ale CI je
  nespouští), `lint-config-missing` (Python a Node bez linteru či formátovače),
  `runtime-unpinned` (nepřipnutá verze Pythonu či Node), `project-docs-missing` (CHANGELOG u repa
  s tagy, SECURITY.md u veřejného repa, CONTRIBUTING od tří autorů), `dependency-bot-missing`
  (Dependabot či Renovate) a `readme-links-broken` (relativní odkazy v README na neexistující
  soubory). Kontroly kódu mlčí u repí s méně než 5 zdrojovými soubory.
- **Lehká statická analýza (#34, 3/4):** čtyři bezpečnostní kontroly, které kód jen čtou
  (Python se parsuje přes `ast`, nic se nespouští ani neimportuje): `python-risks`
  (`eval`/`exec`, `shell=True`, `os.system`, `pickle`, `yaml.load`, `verify=False`,
  `debug=True`, holé `except:`, ladicí zbytky), `js-risks` (`eval`, skládané `exec`, `innerHTML`,
  vypnuté TLS, `dangerouslySetInnerHTML`, `debugger`), `shell-risks` (stažený skript puštěný
  v shellu, `chmod 777`, `rm -rf "$VAR"/…`, skript bez `set -e`) a `compose-risks`
  (`privileged`, `docker.sock`, `network_mode: host`, `cap_add`, databáze na všech rozhraních).
  Testy a vendorovaný kód se přeskakují, nálezů je nejvýš 50 na kontrolu.
- **Závislosti do hloubky (#34, 4/4):** čtyři kontroly nad manifesty a lockfily: `deps-lock-drift`
  (deklarovaná závislost chybí v `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `uv.lock`,
  `poetry.lock` či `Cargo.lock`), `deps-unpinned` (`*`, `latest`, bare řádek v `requirements.txt`,
  git závislost bez `rev`/`@ref`), `deps-install-scripts` (balíčky s `hasInstallScript`
  v npm lockfilu, mlčí s `ignore-scripts=true`) a síťová `deps-unmaintained` (npm `deprecated`,
  PyPI „Inactive“ a poslední vydání starší než 3 roky). Poslední jmenovaná využívá odpovědi
  registrů, které sken stahuje i pro `deps-outdated`, takže nepřibývají žádné dotazy
  (`DepsData.registry`, `deps.registry_info()`).
- **Nápověda v TUI (#30):** dva druhy v jedné obrazovce se dvěma záložkami (přepíná `Tab`).
  `?` otevře nápovědu k aktuální obrazovce (k čemu slouží, jak se s ní pracuje, její zkratky,
  pohyb a globální zkratky), nová `H` (akce `help_all`, jde přemapovat) rovnou úplnou nápovědu:
  postup práce, přehled obrazovek, pojmy, bezpečnostní zásady a všechny zkratky. Texty jsou
  v `tui/helptext.py`, zkratky dál z `keymap.py`; každá obrazovka má `help_context` a test hlídá,
  že nový kontext nezůstane bez textu. Dialogy bez vlastní nápovědy ukážou nápovědu obrazovky pod nimi.

### Opraveno
- **Popisek hostingu u nepřipojeného remote (#58):** u repa na vlastním Forgejo/Gitea
  (např. `100.x.x.x:3000`), které není v Hostingech (2), se ukazuje celá IP adresa. Je to záměr
  (#37): bez nastavení se název hostingu nedá poznat. Známé služby se teď ukazují jménem
  (`GitHub`, `GitLab`, `Codeberg`), shodně s připojeným hostingem. Self-hosted hosting
  se pojmenuje přidáním v Hostingech (2).
- **Sken v hlavičce (#57):** „x zruší sken“ zůstávalo vidět i po dokončení skenu (poslední
  překreslení proběhlo, dokud worker ještě běžel). Ukazatel průběhu je nově zelený a za běhu
  skenu v něm zprava doleva létají černé tečky (náhodně, i víc ve sloupci). Z hlavičky zmizel
  i dovětek „R nový sken všech rep“, zkratka je v dolní liště.
- **Nástroje (klávesa 8): výběr, co nainstalovat (#56):** `i` nově nainstaluje jen nástroj pod
  kurzorem, `I` doinstaluje všechny chybějící (dosavadní chování `i`).

## [0.3.1] – 2026-10-27

### Přidáno
- **Odeslání oprav: push, PR/MR a merge (#39):** po léčbě jde opravnou větev
  `repo-doctor/fixes-<datum>` poslat, otevřít z ní PR/MR a mergnout, každý krok zvlášť
  a s náhledem a potvrzením (výchozí „Zrušit“). V kartě repa `P` push, `C` PR/MR, `M` merge
  na hostingu, `L` lokální merge a `U` push výchozí větve; v CLI
  `repo-doctor publish push|pr|merge|merge-local [--branch B] [--apply]` (bez `--apply` jen náhled).
  - Push: jen opravná větev (a po lokálním merge výchozí), nikdy force ani tagy, hooky se
    nespouštějí, nové commity projdou kontrolou tajemství jako `guard`.
  - PR/MR: GitHub, GitLab, Gitea i Forgejo, popis z commitů; token potřebuje právo zápisu.
  - Merge na hostingu: jen když je CI zelená (nebo žádná není) a hosting hlásí `mergeable`;
    hosting dostane SHA hlavičky, takže merge selže, pokud se větev mezitím změnila. Metoda podle
    `[publish] merge_method` (`auto` = první povolená v repu).
  - Lokální merge: jen fast-forward, pracovní strom se nemění, pokud výchozí větev není
    checkoutnutá; funguje i bez remote.
  - Záruka „nikdy nepushuje“ se mění na „nepushuje bez výslovného pokynu“; sken, MCP server
    i léčba dál nic neposílají. Chyby API hostingu nově nesou jeho vlastní zprávu.
- **Angličtina (#33, fáze 1):** TUI, CLI a zkratky jsou i anglicky. Jazyk se volí podle
  systému (`LANG`/`LC_ALL`: cs_* → čeština, jinak angličtina), v Nastavení / `[ui] language`
  (`auto` | `cs` | `en`), přepínačem `--lang` nebo proměnnou `REPO_DOCTOR_LANG`. Změna
  v Nastavení platí po restartu.
- **Angličtina (#33, fáze 2):** anglicky jsou i nálezy kontrol (názvy, zprávy, důvody
  přeskočení), návrhy oprav a jejich chybová hlášení a dokumentace kontrol
  (`docs/checks/en/`, `explain` a „proč to vadí“ v kartě).
- **Angličtina (#33, fáze 3):** anglicky jsou i reporty (Markdown, HTML s `lang`), šablony
  README/CI/pre-commit/.dockerignore, hook `pre-push`, hlášky hostingů a tokenů, sítě, úklidu,
  synchronizace, aktualizací, plánování a oznámení. Popisy v JSON schématu jsou napevno
  anglicky (schéma je strojový kontrakt, nezávislý na jazyku rozhraní).
- **Detaily repa v kartě (#36):** hlavička karty ukazuje navíc
  - KÓD: jazyky (podíl podle velikosti), počet souborů, velikost a `.git`, licenci,
  - ZÁVISLOSTI: ekosystém, správce balíčků, přímé / všechny závislosti,
  - HISTORIE: první commit, počet commitů, aktivitu za 30 dní a rok, autory, větve, poslední tag,
  - NA HOSTINGU: popis, témata, hvězdy, forky, issues, kdy repo vzniklo a poslední push.

  Vše kromě hostingu se počítá offline. Detaily jsou i v JSON reportu (`repos[].details`).
- **Doinstalace volitelných nástrojů (#24):** `repo-doctor tools [--install] [--yes]`
  a sekce **Nastavení › Volitelné nástroje** ukážou stav `gitleaks`, `wl-clipboard`,
  `xdg-utils`, `libnotify` i klíčenky. Po potvrzení doinstalují chybějící: systémové balíčky
  přes `apt-get`/`dnf`/`pacman`/`zypper` (distribuce podle `/etc/os-release`, viditelně
  v terminálu přes `sudo`), `gitleaks` tam, kde ho distribuce nemá, stažením do
  `~/.local/share/repo-doctor/tools` s ověřením připnutého SHA-256 (8.30.1).
- Sken tajemství používá i `gitleaks` stažený repo-doctorem.
- **Obrazovka Nástroje (`8`, #31):** volitelné nástroje se spravují na vlastní obrazovce
  místo sekce na konci Nastavení. Ukáže původ (systém / stažený repo-doctorem i s verzí),
  `i` doinstaluje chybějící, `u` aktualizuje stažený `gitleaks` na připnutou verzi a `d` ho
  odebere. V CLI totéž: `repo-doctor tools --update` a `--remove NÁSTROJ`.
- TUI jednou upozorní, že sken tajemství by byl s `gitleaks` přesnější.

### Změněno
- **Srozumitelnější popisky (#41):**
  - Hlavička přehledu ukazuje „R nový sken všech rep“, v liště je `R sken všech rep`
    i `r sken repa`.
  - Popisky akcí v nápovědě, paletě a liště říkají, co se stane („skenovat všechna repa“,
    „skrýt nález (allowlist)“, „přesunout do koše“…).
- **Výběr editoru (#40):** Nastavení nabídne editory nainstalované v systému, volbu
  „automaticky ($VISUAL / $EDITOR)“ a vlastní příkaz. Vysvětlí, k čemu editor je (klávesa
  `o` v kartě repa), ukáže, který se opravdu spustí, a upozorní, když není nainstalovaný.
- **Jedna funkce = jedna zkratka (#32):** léčbu otevírá jen `f` (na přehledu i v kartě
  repa), kartu repa `⏎`, na přehled se vracíš `q`/`esc`. Globální `1`–`3` zmizely a ostatní
  obrazovky se přečíslovaly: složky `1`, hostingy `2`, vzdálená repa `3`, nastavení `4`,
  export `5`, úklid `6`, synchronizace `7`. Akce `dash_fix` a `detail_fix` se sloučily do
  `open_fix`. Staré názvy v `[keys]` dál fungují (`screen_fix` → `open_fix`,
  `screen_detail` → `open_card`, `screen_overview` se ignoruje).
- **Sken po spuštění je volitelný (#35):** TUI po startu ukáže poslední uložený výsledek;
  rovnou skenovat začne jen se zapnutou volbou **Nastavení › Sken po spuštění aplikace**
  (`[ui] scan_on_start = true`). Po prvním nastavení v průvodci se skenuje vždy.
- **Konec je `ctrl+q` (#35):** `q` už aplikaci nezavírá, jen vrací o obrazovku zpět.

### Opraveno
- Hlášky odkazovaly na stará čísla obrazovek (Složky „4“, Hostingy „5“) z doby před #32.
- Grafický editor (gedit, Kate, VS Code…) se spouští na pozadí. Dřív TUI zamrzlo, dokud
  se okno editoru nezavřelo. gedit a Kate otevírají soubor nálezu na správném řádku.
- **Skóre už nespadne na 0 (#37):** pod 30 body se jen blíží nule, takže repa s mnoha
  vážnými nálezy se dál liší a nejhorší je nahoře. Skóre od 30 výš se nemění. Při shodném
  skóre se řadí podle počtu HIGH, MED a LOW nálezů.
- Sloupec HOSTING u remote na IP adrese ukazoval jen první číslo (`100` místo
  `100.121.109.115`).
- Příkazová paleta u příkazu „Konec“ ukazovala `Ctrl+C` místo skutečné klávesy.
- **Zavření aplikace zastaví veškerou práci (#35):** běžící sken se zruší a git i gitleaks
  podprocesy (včetně jejich potomků) se ukončí. Proces dřív po zavření TUI čekal, než
  rozběhnuté git příkazy doběhnou.

## [0.3.0] – 2026-10-16

### Změněno
- **Instalace bez Pythonu a dalších prostředí (#21):** repo-doctor se vydává jako samostatná
  aplikace (PyInstaller, vlastní Python i knihovny) v balíčcích `.deb` (Debian/Ubuntu),
  `.rpm` (Fedora/RHEL), AUR `repo-doctor-bin` a jako tarball s `install.sh` pro ostatní
  distribuce; jen x86_64. Instalace přes uv/pipx už není podporovaný způsob a z dokumentace zmizela.
- PKGBUILD v `packaging/aur/` je teď šablona balíčku `repo-doctor-bin` (sestavená aplikace),
  hotový PKGBUILD je přiložený ke každému vydání.

### Přidáno
- Aktualizace: balíčky `.deb`/`.rpm` přidají podepsaný APT/DNF repozitář na GitHub Pages,
  takže nové verze přicházejí s aktualizací systému.
- `repo-doctor update [--check]`: zjistí novou verzi; instalaci z tarballu aktualizuje sám
  po ověření podpisu `SHA256SUMS` klíčem zabudovaným v aplikaci a kontrolního součtu.
- TUI jednou denně upozorní na novou verzi s návodem podle způsobu instalace
  (`[updates] check`, v offline režimu se nekontroluje).
- Workflow `release.yml`: tag `vX.Y.Z` sestaví aplikaci, otestuje instalaci na Debianu 12,
  Ubuntu 22.04/24.04, Fedoře a Archu, vytvoří GitHub Release a nasadí repozitáře na Pages.

### Opraveno
- Plánovaný sken v sestavené aplikaci spouští přímo její binárku (ne `python -m`).

## [0.2.0] – 2026-10-14

### Přidáno
- `repo-doctor mcp`: MCP server (stdio) jen pro čtení – nástroje `list_repos`, `repo_status`,
  `repo_findings`, `search_findings`, `last_scan_summary`, `scan`, `explain_check`; offline
  ve výchozím stavu (`[mcp] network`), maskované výstupy, stránkování.
- Kontrola `email-exposure`: tvůj osobní e-mail v historii veřejného repa (maskovaný
  `u***@user.abc`); léčba nastaví v repu lokálně `user.email` na noreply adresu hostingu.
- Kontrola `ci-security`: nepřipnuté akce, `pull_request_target` s kódem z PR, injekce výrazů
  do `run:`, široká oprávnění tokenu, tajemství v logu, self-hosted runner ve veřejném repu;
  léčba připne akce na SHA zjištěné přes API GitHubu (`@<sha> # v4`).
- Kontrola `duplicate-clone`: stejný remote (SSH/HTTPS, aliasy) nebo kořenový commit napříč
  sledovanými složkami, s porovnáním stavu klonů; přehled jde seskupit podle remotu (`alt+g`).
- Kontrola `license-compat`: licence přímých závislostí (PyPI, npm, crates.io) vs. permisivní
  licence projektu – silný copyleft a chybějící licence; informativní, ne právní rada.
- `repo-doctor sbom REPO` a export z karty repa (`b`): SBOM CycloneDX 1.5 z lockfilů, bez sítě
  (licence z cache registrů).
- Úklid místa: kontrola `disk-usage`, obrazovka **Úklid** (`9`) a `repo-doctor clean`
  (náhled / `--apply`) – jen složky ignorované gitem, přes koš (freedesktop Trash), trvalé
  smazání jen s dvojím potvrzením; nabízí i celé duplicitní klony bez změn.
- Kontrola `prepush-guard` a `repo-doctor guard`: hlídač tajemství při pushi – léčba přidá hook
  do pre-commitu (stage pre-push), nebo jen lokálně `.git/hooks/pre-push`.
- Synchronizace: obrazovka **Synchronizace** (`0`) a `repo-doctor sync` – stav rep vůči remotu
  (pozadu / napřed / rozdělené) a „Rychle dohnat“ jen `git merge --ff-only` u čistých rep,
  s náhledem a potvrzením; nikdy merge commit, rebase, reset ani push.
- Plánovaný sken: `repo-doctor schedule install|status|remove|test` a sekce v Nastavení –
  uživatelský systemd timer spouští `scan --scheduled`, který upozorní jen na změny (nové HIGH,
  nově veřejné repo s citlivým obsahem, nové zranitelné závislosti) přes `notify-send`, ntfy
  nebo `sendmail`; text bez tajemství a cest. Poslední běh ukazuje horní panel TUI.
- Léčba umí i lokální akce bez commitu (`.git/config`, hook) a varianty oprav.

### Bezpečnost
- `http://` jen pro hosty výslovně povolené v `allow_http_hosts` (hostname, `*.domena`, IP,
  CIDR) – rozhoduje se pro každý příkaz gitu zvlášť, přesměrování se nenásledují, token
  hostingu po `http` odejde jen na povolené hosty. Výchozí chování se nemění.
- Nové funkce, které mění soubory nebo repa (úklid, synchronizace, lokální léčba, plánování),
  mají vždy náhled a potvrzení s výchozí volbou „Zrušit“ a nikdy nepushují; úklid maže jen
  přes koš, synchronizace jen fast-forwardem a odmítne repo cizího vlastníka nebo s vlastními
  filtry. Všechna volání gitu dál běží s hardeningem z 0.1.4 (hooky vypnuté).
- MCP server je jen pro čtení a ve výchozím stavu offline; upozornění plánovaného skenu
  neobsahují tajemství ani cesty k souborům; ntfy po `http` jen na `allow_http_hosts`.

### Změněno
- Nové závislosti `mcp` a `pyyaml` (MCP server, čtení workflow GitHub Actions).
- Přehled jde seskupit i podle remotu (`alt+g`: triáž / složka / hosting / remote).
- Nastavení (`7`) má novou sekci *Plánovaný sken*; horní panel ukazuje poslední plánovaný běh.
- Vlastní CI workflow má akce připnuté na SHA (dogfooding `ci-security`).
- Tabulky klávesových zkratek v README se kontrolují testem proti `keymap.py`.

## [0.1.4] – 2026-10-03

### Bezpečnost
- Cizí repo už přes `.git/` ani lokální konfiguraci nespustí program při skenu, `--fetch`, `F`
  ani léčbě: hooky jsou vypnuté (`core.hooksPath=/dev/null`, i globální), fetch/ls-remote/clone
  předávají `--upload-pack=git-upload-pack` a nestahují submoduly, lokální credential helpery,
  `core.gitProxy`, `core.alternateRefsCommand`, proxy a `http.sslVerify` se neutralizují.
  Helpery a SSH nastavení z tvé globální konfigurace fungují dál.
- Síťové operace jen přes `https` a `ssh` (`GIT_ALLOW_PROTOCOL`); remote s `git://`, `http://`,
  `file://`, lokální cestou nebo `ext::` se nefetchuje a nahlásí se česky proč.

### Přidáno
- TUI: zkratka `F` spustí sken s `git fetch` (jako `repo-doctor scan --fetch`); selhání
  fetche ohlásí notifikací, přeložená SSH hláška je v kartě repa. V offline režimu se odmítne. (#15)
- Testy karty repa, reportů a okrajových větví SSH sondy a detekce cizího vlastníka. (#13, #14)

## [0.1.3] – 2026-10-02

### Opraveno
- `core.sshCommand` se najde i v souborech vložených do globální/systémové konfigurace přes
  `[include]` (`git config --includes`). Podmíněné `includeIf` podle složky se mimo repo
  nevyhodnotí – takové nastavení patří do `GIT_SSH_COMMAND` nebo `~/.ssh/config`.
  Lokální konfigurace zkoumaných rep se dál nikdy nečte.

## [0.1.2] – 2026-10-02

### Opraveno
- Git respektuje globální/systémový `core.sshCommand` (vlastní klíč, `-F` konfigurace);
  `-o BatchMode=yes` se jen přidává na konec. Pořadí: proměnná `GIT_SSH_COMMAND` →
  globální/systémový `core.sshCommand` → `ssh`. Lokální `core.sshCommand` cizího repa se
  dál nikdy nepoužije. Nová volba `ssh_batch_mode = false` pro wrappery.
- Typické SSH chyby (neznámý klíč serveru, odmítnutý SSH klíč, nedostupný server) mají
  srozumitelné české hlášky s postupem při klonu, testu připojení, `--fetch` i v CLI; původní
  text gitu zůstává v detailu.
- Repo cizího vlastníka (git: „detected dubious ownership“) už nevyrábí řadu chyb: nespustí
  se v něm žádný další příkaz gitu a skóre se nepočítá (`–`, skupina NELZE ZKONTROLOVAT).

### Přidáno
- Kontrola `unsafe-ownership` (LOW) s postupem `git config --global --add safe.directory
  <cesta>` – repo-doctor sám `safe.directory` nikdy nenastavuje.
- Test připojení hostingu při `clone_protocol = "ssh"` ověří i SSH (`git ls-remote`).
- JSON report: `score` může být `null`, nové pole `untrusted_owner`, pásmo `unchecked`.

## [0.1.1] – 2026-10-01

### Změněno
- Otisk tajemství je scrypt s pevnou solí (v2) – **allowlist položky pro tajemství je nutné
  přegenerovat** (`repo-doctor scan . --offline --report json --only secrets-history`). (#8)
- Klávesy průvodce a formulářových dialogů jsou v registru zkratek (`wizard_finish`,
  `wizard_add_forge`, `dialog_save`) – jdou přemapovat a jsou v nápovědě. (#2)
- JSON report obsahuje `finding.data`, tep je na jednom řádku; MD/HTML ukazují místní čas se zónou. (#6)

### Opraveno
- Enter v poli ukládá ve všech formulářových dialozích. (#3)
- Sloupce triáže se přizpůsobí místu v panelu při zapnutém levém panelu. (#4)
- Léčba zobrazuje celé dvouřádkové položky předpisu a na repu se změnami nic nepředvybírá. (#5)
- Lokální/neregistrové balíčky (poetry directory/git, npm `file:`/`link:`) se neposílají na OSV. (#7)
- Timeout `token_cmd` ukončí celou skupinu procesů. (#9)

## [0.1.0] – 2026-10-01

### Přidáno
- TUI (Textual) v konceptu „Triáž“: přehled s pásmy a tepem, karta repa s diagnózou,
  léčba s diffem a potvrzením, složky, hostingy, vzdálená repa, nastavení, export,
  nápověda, průvodce prvním spuštěním a příkazová paleta; světlé i tmavé téma.
- 30 kontrol v kategoriích Bezpečnost, Údržba, Stav gitu a Hosting.
- Automatické opravy (`.gitignore`, citlivé soubory, licence, pre-commit, CI, README,
  `.dockerignore`) do nové větve `repo-doctor/fixes-<datum>` bez dotyku pracovního stromu.
- Hostingy GitHub (vč. Enterprise), Gitea/Forgejo a GitLab jen pro čtení; tokeny z klíčenky,
  proměnné prostředí nebo příkazu.
- Reporty Markdown, JSON (schéma v1) a samostatné HTML; CLI `scan`, `explain`, `checks`,
  `forges test`, `config path|validate`.
- Přemapování zkratek v `[keys]` s kontrolou kolizí.
