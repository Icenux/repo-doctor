# trojan-source – Skryté Unicode znaky ve zdrojovém kódu

**Kategorie:** Bezpečnost · **Severity:** MED (neviditelné znaky LOW) · **Automatická oprava:** ne

## Co kontrola hledá

Čte zdrojové soubory (`*.py`, `*.js`, `*.ts`, `*.go`, `*.rs`, `*.c`, `*.java`, `*.kt`, `*.rb`, `*.php`, `*.cs`, `*.swift`, `*.sh` a další, včetně testů; bez vendorovaného kódu) a hledá:

- **řídicí znaky směru textu** (bidi) U+202A–U+202E a U+2066–U+2069 a značky směru U+200E (LRM), U+200F (RLM) a U+061C (ALM) na řádku, kde není hebrejské ani arabské písmo – MED;
- **neviditelné znaky** U+200B (mezera nulové šířky), U+2060 (word joiner), U+FEFF jinde než na začátku souboru a výplňové znaky Hangul (U+115F, U+1160, U+3164, U+FFA0) a spojovače ZWNJ/ZWJ (U+200C, U+200D) hned vedle písmene, číslice nebo `_` z ASCII (`admin\u200c`) – LOW.

Hledá i v komentářích a v řádcích nad 1000 znaků, protože útok se schovává právě tam. Spojovače mezi emoji nebo písmeny perštiny a značky směru v hebrejském či arabském textu se nehlásí – tam patří. Markdown a jiné texty se nečtou. Jeden nález na soubor a pravidlo, s prvním řádkem a počtem výskytů.

## Proč to vadí

Útok Trojan Source (CVE-2021-42574) přeskládá pomocí bidi znaků zobrazení kódu: v editoru i v revizi vypadá řádek jako komentář nebo neškodná podmínka, ale překladač ho čte jinak. Neviditelné znaky vytvoří dva identifikátory, které vypadají stejně, nebo řetězec, který se s očekávanou hodnotou nikdy neshoduje.

## Postup

1. Otevři řádek v editoru, který řídicí znaky ukazuje (VS Code to dělá sám, `cat -A`, `git diff` s `core.pager = less -U`).
2. Znak smaž. Potřebuje-li kód text psaný zprava doleva, dej ho do řetězce jako escape (`"‮"`), ne doslova.
3. Pochází-li znak z cizího příspěvku, považuj změnu za podezřelou a projdi ji celou.
