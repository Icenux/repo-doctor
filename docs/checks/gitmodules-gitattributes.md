# gitmodules-gitattributes – Podezřelé .gitmodules a .gitattributes

**Kategorie:** Bezpečnost · **Severity:** MED · **Automatická oprava:** ne

## Co kontrola hledá

**`.gitmodules`** (verze v indexu, tedy to, co dostane klon):

- URL začínající `-` (HIGH) – git ji může předat jako volbu, např. `--upload-pack=<příkaz>`.
- Protokol `ext::` (HIGH) – spouští libovolný příkaz.
- Místní soubor `file://` nebo absolutní cesta (MED) – klon čte z disku mimo repo.
- Jméno nebo cesta submodulu s `..`, absolutní, začínající `-` nebo vedoucí do `.git/` (HIGH) – zápis mimo pracovní strom, přepis konfigurace nebo hooků.
- `update = !příkaz` (MED) – vlastní příkaz pro `git submodule update`.

Relativní URL (`../lib.git`), `https://` a SSH jsou v pořádku. Nešifrované `http://` a `git://` hlásí kontrola `submodule-state`.

**`.gitattributes`** (všechny sledované, i v podsložkách, včetně maker `[attr]`): vlastní ovladače `filter=`, `diff=` a `merge=`. Neohlásí se `lfs`, vestavěné diffy gitu (`diff=python`, `diff=markdown`…) ani vestavěné merge (`text`, `binary`, `union`). Atribut sám nic nespustí – program určuje až konfigurace gitu. Je-li ovladač nastavený v lokální nebo globální konfiguraci, nález je MED (git ho spustí), jinak LOW. Neohlásí se `merge=<x>`, jehož jediná nastavená volba v lokální i globální konfiguraci je `merge.<x>.driver` s hodnotou přesně `true` nebo `false` (ustálené `merge=ours`) – git tím nic nespustí; jakýkoli jiný příkaz vedle nebo místo ní se hlásí dál.

Nic se neklonuje ani nespouští, `.gitmodules` se čte přes `git config --blob`.

## Proč to vadí

Upravené `.gitmodules` patří ke známým útokům na git (CVE-2018-11235, CVE-2018-17456, CVE-2024-32002): podvržená cesta nebo jméno zapíše při `git clone --recurse-submodules` do `.git` hook, který se hned spustí, a URL s pomlčkou nebo `ext::` spustí příkaz. Opravené verze gitu většinu z toho odmítnou, ale starší git nebo jiné nástroje (IDE, CI) ne. Vlastní ovladač v `.gitattributes` bývá návnada: README pak radí „nastav si `git config filter.x.smudge …`“ a od té chvíle běží cizí program při každém checkoutu.

## Postup

1. U cizího repa neklonuj se submoduly (`--recurse-submodules`), dokud nezkontroluješ `.gitmodules`; drž git aktuální.
2. Cestu a URL submodulu oprav (`git config -f .gitmodules submodule.<jméno>.url https://…`) a commit.
3. Ovladač z `.gitattributes`, kterému nedůvěřuješ, nenastavuj; už nastavený odeber: `git config --unset filter.<jméno>.smudge` (a `clean`, `process`).
4. Je-li ovladač záměrný a důvěryhodný, nález potlač přes allowlist.
