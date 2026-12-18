# scan-incomplete – Nekompletní sken

**Kategorie:** Údržba, u bezpečnostních kontrol Bezpečnost · **Severity:** LOW, u bezpečnostních kontrol MEDIUM · **Automatická oprava:** ne

## Co kontrola hledá

Kontrola historie (tajemství, velké soubory) nestihla doběhnout v časovém limitu `limits.history_timeout_s` a byla korektně přerušena. Skener tajemství tu hlásí i soubory, které prohledat neumí: archivy a balíčky (`.zip`, `.tar.gz`, `.jar`, `.whl`…) a textové i binární soubory větší než `limits.max_file_kb` (kromě obrázků, zvuku, videa, písem a PDF). Jar Gradle a Maven wrapperu na jeho místě (`…/gradle/wrapper/gradle-wrapper.jar`, `…/.mvn/wrapper/maven-wrapper.jar`, v kořeni i v podsložce) se nepočítá, ale jen když je vedle něj v gitu i `gradle-wrapper.properties`, resp. `maven-wrapper.properties`; jar bez nich se hlásí.

Závažnost závisí na kontrole: u bezpečnostních (tajemství ve stromu i historii, statická analýza) je nález **MEDIUM** v kategorii Bezpečnost a na Dashboardu je u názvu repa text **neúplný sken**. Repo, kde sken tajemství neprošel celý, tak nikdy nevypadá jako čisté. U ostatních kontrol (velké soubory v historii) zůstává LOW v kategorii Údržba. LOW zůstává i tehdy, když se neúplnost týká jen výpisu – statická analýza ukáže prvních 50 nálezů, `email-exposure` projde jen omezený počet posledních commitů a hlásí to spolu s nálezy.

## Proč to vadí

Výsledek dané kontroly nemusí být úplný – nález v nedoběhnuté části historie mohl zůstat skrytý. Repo „bez nálezů“ s neúplným bezpečnostním skenem nemusí být čisté.

## Postup

1. Zvyš `limits.history_timeout_s` v `config.toml` nebo v `.repo-doctor.toml` daného repa.
2. Případně nainstaluj `gitleaks`, který je na velkých repech rychlejší.
3. Archiv s tajemstvími nepatří do repa; u souborů nad limit zvyš `limits.max_file_kb`, nebo nález s důvodem přidej do allowlistu.
