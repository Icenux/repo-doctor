"""Texty nápovědy v TUI: stránka pro každou obrazovku (klíče = `keymap.CONTEXTS`) a obecná část.

Zkratky se do nápovědy berou z `keymap` (jediný zdroj pravdy), tady jsou jen vysvětlující
texty. Překládají se až při zobrazení (`_()` nad hodnotami z `N_()`).
"""

from __future__ import annotations

from dataclasses import dataclass

from repo_doctor.i18n import N_


@dataclass(frozen=True)
class Page:
    """Nápověda jedné obrazovky: k čemu slouží a jak se s ní pracuje."""

    intro: str
    points: tuple[str, ...] = ()


# Obsah záložky „Vše“: (nadpis, odstavce)
GENERAL: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        N_("Co je repo-doctor"),
        (
            N_(
                "repo-doctor projde tvoje git repozitáře, najde bezpečnostní a hygienické "
                "problémy a umí bezpečně připravit opravy. Ovládá se jen z klávesnice, "
                "myš je volitelná."
            ),
        ),
    ),
    (
        N_("Typický postup"),
        (
            N_("1. Sken (R) projde všechna repa ve sledovaných složkách (1)."),
            N_(
                "2. Dashboard seřadí repa podle závažnosti nálezů; ⏎ otevře kartu repa "
                "s vysvětlením a postupem u každého nálezu."
            ),
            N_("3. Léčba (f) připraví opravy do nové větve; nic se neposílá ven."),
            N_(
                "4. Na kartě repa pošleš opravnou větev (push), založíš PR/MR a po zelené CI "
                "ho mergneš – každý krok zvlášť a po potvrzení."
            ),
            N_("5. Úklid (6) a synchronizace (7) se starají o místo na disku a o aktuální repa."),
        ),
    ),
    (
        N_("Obrazovky"),
        (
            N_(
                "Horní lišta ukazuje záložky s čísly: 0 dashboard · 1 složky · 2 hostingy · "
                "3 vzdálená repa · 6 úklid · 7 synchronizace · 5 export · 4 nastavení · "
                "8 nástroje. Aktivní je zvýrazněná, vpravo je stav připojení a čas skenu."
            ),
            N_(
                "Pod ní jsou drobečky (Dashboard › repo › Léčba) a u repa jeho postup "
                "sken → léčba → push → PR → CI → merge; na Dashboardu místo postupu řádek "
                "„Co teď“."
            ),
            N_(
                "Nad klávesami je stavový řádek s výsledkem poslední akce a průběhem skenu; "
                "vyskakovací hláška zůstává jen u chyb. Vlevo dole jsou akce obrazovky "
                "(hlavní zvýrazněná), vpravo vždy esc zpět, ? nápověda a ctrl+p příkazy."
            ),
            N_(
                "Dashboard (triáž) je domovská obrazovka, kam se vrátíš přes 0, q nebo Esc. "
                "Na každé obrazovce ukáže ? nápovědu jen k ní."
            ),
            N_(
                "Do 130 sloupců ukáže sloupec Další krok jen klávesu a první slovo a seznam "
                "schová nejdřív Aktivitu, pak Hosting a nakonec Viditelnost. Zhruba pod 110 "
                "sloupců se záložky zkrátí, pod 100 zůstanou jen jejich čísla, zmizí levý panel "
                "a náhled ukazuje jen Co s tím; pod 80 sloupců repo-doctor požádá o širší okno."
            ),
        ),
    ),
    (
        N_("Pojmy"),
        (
            N_("▲ HIGH / ◆ MED / ● LOW – závažnost nálezu; skóre repa je z nich odvozené."),
            N_(
                "Jistota nálezu – jistý / pravděpodobný / odhad; odhad (např. ukázkový klíč "
                "v návodu) strhne body, ale repo do pásma HIGH (1–39) nedá."
            ),
            N_(
                "Allowlist (a na kartě) skryje nález, který bereš jako záměr; "
                "odebrat ho jde v Nastavení (4)."
            ),
            N_(
                "Offline režim (O) vypne síťové kontroly (OSV, registry, API hostingů); "
                "nový sken spustí R."
            ),
            N_("Koš – úklid (6) přesouvá do koše, trvale maže jen výslovné D po potvrzení."),
            N_("Synchronizace (7) dohání jen fast-forward, nikdy nepřepisuje lokální práci."),
        ),
    ),
    (
        N_("Bezpečnost"),
        (
            N_(
                "Skenování jen čte. Co mění soubory, repa nebo hosting, má náhled "
                "a potvrzení s výchozí volbou „Zrušit“. Push nikdy nejde silou "
                "(force), merge na hostingu jen po zelené CI."
            ),
        ),
    ),
    (
        N_("Nastavení a tipy"),
        (
            N_(
                "Zkratky jdou přemapovat v config.toml, sekce [keys] "
                '(akce = "klávesa"); Ctrl+P otevře příkazovou paletu '
                "se všemi akcemi a hledáním repa podle názvu."
            ),
            N_(
                "Esc = zpět / zavřít dialog · ⏎ = otevřít nebo potvrdit · ctrl+s = uložit formulář."
            ),
        ),
    ),
)

PAGES: dict[str, Page] = {
    "dashboard": Page(
        N_(
            "Dashboard: všechny repozitáře seřazené podle závažnosti nálezů (triáž). "
            "Odtud se začíná i končí práce."
        ),
        (
            N_("R spustí sken všech repozitářů, r jen vybraného; x běžící sken zruší."),
            N_(
                "⏎ otevře kartu repa s nálezy, f rovnou léčbu (opravy), p odeslání oprav "
                "vybraného repa."
            ),
            N_(
                "Sloupec Další krok říká, co repo posune nejvíc: léčbu a kolik oprav udělá sama, "
                "tajemství k ruční výměně, větev čekající na push nebo PR čekající na CI."
            ),
            N_(
                "Náhled dole ukazuje vlevo, proč má repo takové skóre (nálezy se značkou ✓ léčba "
                "nebo ručně), vpravo co s tím a postup repa sken → léčba → push → PR → CI → merge. "
                "v náhled skryje (seznam dostane jeho řádky) a znovu ukáže; volba se pamatuje."
            ),
            N_(
                "/ hledá repo podle názvu, P nechá jen problémová repa, alt+1/2/3 filtruje "
                "závažnost; kolik rep filtr schoval, je napsané pod seznamem."
            ),
            N_(
                "Kurzor přeskakuje hlavičky skupin; z sbalí skupinu vybraného repa, na sbalené "
                "hlavičce ji z nebo ⏎ rozbalí. alt+g přepíná seskupení (triáž / složka / hosting)."
            ),
            N_("S řadí podle sloupce, s obrátí řazení."),
            N_(
                "Skupiny HIGH / MED / LOW / BEZ NÁLEZŮ třídí repa podle nejzávažnějšího nálezu; "
                "uvnitř skupiny jdou repa podle skóre. HIGH nález s jistotou odhad se počítá "
                "jako MED: repo je ve skupině MED a ve sloupci ▲ má otazník (1?). Filtr ▲ HIGH "
                "v levém panelu počítá stejně, ukáže tedy stejná repa jako skupina HIGH."
            ),
            N_(
                "i ignoruje vybrané repo: zešedne a v triáži je ve skupině Ignorovaná pod "
                "Bez nálezů. Jde jen o vzhled, repo se dál skenuje; znovu i ignorování zruší."
            ),
            N_(
                "Blok Běží a čeká nahoře v levém panelu ukazuje běžící opravy, selhaná CI, "
                "větve a PR čekající na další krok a nepřečtené výsledky léčby; ⏎ otevře "
                "Odeslání oprav daného repa, N označí vše jako přečtené. V užším terminálu "
                "je vpravo ve stavovém řádku."
            ),
        ),
    ),
    "detail": Page(
        N_("Karta repa: vlevo nálezy podle toho, co s nimi, vpravo diagnóza vybraného nálezu."),
        (
            N_(
                "Hlavička: skóre a za co body ubyly, větev, remote a viditelnost; CI, ochrana "
                "větve, alerty a otevřené PR z hostingu."
            ),
            N_(
                "Nálezy jsou ve skupinách Opraví léčba (f), Ručně (o otevře soubor), Nastavení "
                "hostingu (w otevře web) a K posouzení (a skryje); alt+g je seskupí podle kategorií."
            ),
            N_("j/k vybírají nález; vpravo je proč to vadí, co udělá léčba a co zbývá na tobě."),
            N_(
                "a skryje nález do allowlistu, o otevře soubor v editoru, w repo na webu, y zkopíruje cestu."
            ),
            N_(
                "Skryté nálezy jsou šedě ve sbalené skupině Skryté (allowlist) na konci seznamu; "
                "a vybraný skrytý nález vrátí mezi nálezy."
            ),
            N_("p otevře stránku Odeslání oprav: push, PR/MR, merge a stav CI opravné větve."),
        ),
    ),
    "publish": Page(
        N_(
            "Odeslání oprav: kde je opravná větev na cestě ven – push, PR/MR, CI a merge na jednom místě."
        ),
        (
            N_(
                "Nahoře je cesta větve jako pět karet: Push, PR, CI, Merge a Sync. Každá má stav, "
                "podrobnosti a klávesu, aktuální krok je zvýrazněný."
            ),
            N_(
                "Vpravo je Další krok (co udělat teď, co při selhání CI a jak nečekat) a časová osa "
                "Co se už stalo."
            ),
            N_(
                "P pošle větev, C vytvoří PR/MR, M ho mergne – každý krok zvlášť a s potvrzením (výchozí Zrušit)."
            ),
            N_(
                "Po merge na hostingu stáhne výchozí větev Synchronizace (7); obnoví i soubory, "
                "které oprava přestala verzovat."
            ),
            N_(
                "Merge jde jen po doběhnuté zelené CI; dokud běží, stránka se sama obnovuje, ctrl+r načte stav hned."
            ),
            N_("L posune výchozí větev lokálně (jen fast-forward), U ji pak pošle na remote."),
            N_(
                "v přepne tabulku kontrol na průběh CI: graf jobů jako na GitHub Actions "
                "(✓ prošel, ✗ selhal, točící se kolečko běží, ○ čeká, ⊘ přeskočen)."
            ),
            N_(
                "V průběhu šipky nebo j/k vybírají job, ⏎ rozbalí jeho kroky, w otevře job na webu; "
                "v tabulce ⏎ rozbalí kroky jobu přímo pod ním."
            ),
            N_("w mimo průběh otevře PR/MR na webu."),
            N_(
                "D dotáhne větev na pozadí: chybějící push a PR, čekání na CI a po zelené CI merge. "
                "Při chybě CI se zastaví a upozorní v bloku Běží a čeká."
            ),
        ),
    ),
    "fix": Page(
        N_("Léčba: výběr oprav a náhled změn dřív, než se cokoli stane."),
        (
            N_(
                "space vybere nebo zruší opravu, A vybere vše nebo nic; vpravo je náhled změn (diff)."
            ),
            N_(
                "U každé opravy je, co udělá, kolik commitů a souborů a co zbývá ručně; opravy "
                "stejného souboru se složí do jednoho. v přepne na jinou variantu opravy."
            ),
            N_(
                "Pod předpisem je „Nejde opravit automaticky“ s důvodem a blok „Co se stane“: "
                "větev, commity, soubory a dvě cesty dál."
            ),
            N_("⏎ provede vybrané až po potvrzení. Změny vzniknou jen v nové větvi."),
            N_("Nic se nepushuje – odeslání je samostatný krok na kartě repa."),
            N_(
                "D vyléčí vybrané a na pozadí dotáhne push, PR, čekání na CI a po zelené CI merge; "
                "průběh je v bloku Běží a čeká na Dashboardu."
            ),
        ),
    ),
    "folders": Page(
        N_("Složky, ve kterých repo-doctor hledá repozitáře."),
        (
            N_("n přidá složku, e ji upraví, d odebere (soubory na disku se nemažou)."),
            N_("space složku dočasně vypne nebo zapne; po změně spusť nový sken (R)."),
        ),
    ),
    "forges": Page(
        N_(
            "Hostingy (GitHub, GitLab, Codeberg, Forgejo…), ze kterých se čtou data o CI, PR a alertech."
        ),
        (
            N_("n přidá hosting, e ho upraví, d odebere."),
            N_(
                "T otestuje připojení; výpadek hostingu nic neblokuje, kontroly se označí jako nedostupné."
            ),
            N_(
                "Token se ukládá podle zvoleného zdroje (proměnná, příkaz, keyring), nikdy do reportů."
            ),
        ),
    ),
    "remote": Page(
        N_("Repozitáře na hostingu, které nemáš lokálně, a naopak."),
        (
            N_("v přepíná pohled „chybí lokálně“ ↔ „jen lokálně“."),
            N_(
                "c naklonuje vybrané repo po potvrzení do vybrané složky; existující složku nikdy nepřepíše."
            ),
            N_("ctrl+r načte seznam znovu."),
        ),
    ),
    "settings": Page(
        N_("Nastavení aplikace; změny se ukládají okamžitě."),
        (
            N_("Plánovaný sken (denně / týdně) a test upozornění."),
            N_("Sken po spuštění a jazyk aplikace."),
            N_(
                "MCP server: co smí AI asistent (rozsah, síť, jednotlivé zápisy) a hotové připojení pro Claude."
            ),
            N_("Seznam skrytých nálezů (allowlist): d vybranou položku odebere."),
        ),
    ),
    "tools": Page(
        N_("Volitelné externí nástroje (např. gitleaks), které kontroly umí využít."),
        (
            N_("i nainstaluje vybraný nástroj, I všechny chybějící."),
            N_("u aktualizuje stažené nástroje, d vybraný odebere."),
        ),
    ),
    "export": Page(
        N_("Export výsledku skenu do souboru."),
        (
            N_("Vyber formát (Markdown, JSON, HTML) a cestu, e report uloží."),
            N_("JSON má stabilní, verzované schéma pro skripty a CI."),
        ),
    ),
    "cleanup": Page(
        N_("Úklid místa: regenerovatelné složky (node_modules, .venv, target…) v repech."),
        (
            N_("space vybere repo, A vybere vše nebo nic; vidíš, kolik místa se uvolní."),
            N_("⏎ přesune vybrané do koše po potvrzení (jde vrátit)."),
            N_("D smaže trvale – jen po výslovném potvrzení."),
        ),
    ),
    "sync": Page(
        N_("Synchronizace: dohnání repozitářů za jejich remote."),
        (
            N_("f stáhne novinky (fetch) a ukáže, která repa jsou pozadu."),
            N_("space vybere repo, ⏎ dožene vybraná po potvrzení."),
            N_(
                "Dohání se jen fast-forward; repa s lokálními změnami nebo rozcházející se větví se přeskočí."
            ),
        ),
    ),
    "wizard": Page(
        N_("Průvodce prvním spuštěním: výběr složek a případně hostingu."),
        (
            N_("Vybrané složky se uloží do konfigurace a hned se naskenují."),
            N_("ctrl+s uloží a spustí sken, ctrl+n přidá hosting, Esc průvodce přeskočí."),
        ),
    ),
    "dialog": Page(
        N_("Formulářový dialog (složka, hosting, klon)."),
        (
            N_("tab přechází mezi poli; v poli cesty přijme návrh."),
            N_("ctrl+s formulář uloží, Esc ho zavře bez uložení."),
        ),
    ),
    "allow": Page(
        N_("Skrytí nálezu (a na kartě repa): proč nález skrýváš, zvolíš jednou klávesou."),
        (
            N_(
                "Druh důvodu se uloží u výjimky v config.toml; vlastní důvod napíšeš textem, "
                "Esc nic neskryje."
            ),
            N_(
                "Nastavení (4) a příkaz repo-doctor config allowlist ukážou, které kontroly "
                "skrýváš nejčastěji jako plané – jen z config.toml, nic se neodesílá."
            ),
        ),
    ),
}
