# personal-data – Osobní údaje v souborech a historii

**Kategorie:** Bezpečnost · **Severity:** LOW (MEDIUM ve veřejném repu) · **Automatická oprava:** ne

## Co kontrola hledá

- **Tvoje výrazy** z volby `my_terms` v globální konfiguraci (jméno, login, názvy strojů a serverů, interní domény…) ve verzovaných souborech a v přidaných řádcích celé historie (`git log --all`, v časovém limitu `limits.history_timeout_s`). Hledá se bez ohledu na velikost písmen a jen celé výrazy (`nekdo42` nenajde v `nekdo42x`); výrazy kratší než 3 znaky se ignorují. V historii hledá i tvou domovskou složku (`/home/<login>`). Výskyt, který je i v aktuálních souborech, se z historie nehlásí znovu.
- **Absolutní cesty do domovské složky** (`/home/<jméno>/…`, `/Users/<jméno>/…`, `C:\Users\<jméno>\…`) v souborech – prozrazují uživatelské jméno a strukturu disku. Vzorová a zástupná jména z návodů a testů (`user`, `username`, `runner`, `ubuntu`, `foo`, `foobar`, `hello`, `someone`, číslované `user1`, `test2`, `$USER`…) se nehlásí; jméno, které vypadá jako skutečný účet, ano.
- **GPS souřadnice v EXIF** obrázků (`.jpg`, `.png`, `.webp`, `.tif`) – místo, kde byla fotka pořízená.
- **Autora v metadatech** PDF (`/Author`, XMP `dc:creator`, i v komprimovaných proudech objektů) a dokumentů Office (`.docx`, `.xlsx`, `.pptx` – `dc:creator`, `cp:lastModifiedBy`; `.odt`, `.ods`, `.odp`). Výchozí hodnoty programů (`Microsoft Office User`, `Unknown`…) se nehlásí.

Velikost písmen se nerozlišuje ani u písmen s diakritikou, v souborech i v historii. Nález tvé domovské složky z historie říká „přidal cestu do tvé domovské složky“. Různí uživatelé ve stejném souboru jsou samostatné nálezy, i když mají stejné počáteční písmeno.

Výraz, jméno ani cesta se nikdy nevypisují celé – jen první znak (`n***`), stejně jako e-maily. Volbu `my_terms` zná jen globální konfigurace (`~/.config/repo-doctor/config.toml`, v TUI Nastavení); `.repo-doctor.toml` v repu ji nezná, seznam by jinak skončil v gitu. Soubory se jen čtou (obrázky do 256 kB od začátku, PDF do 16 MB, metadata Office do 1 MB), nic se nespouští. Nejvýš 50 nálezů na repo.

## Proč to vadí

Jméno, login, názvy vlastních strojů nebo serverů a domovské cesty prozrazují, kdo repo psal a jak vypadá jeho síť a počítač. Fotka s GPS ukáže, kde bydlíš. Ve veřejném repu je to vidět hned, v privátním po první změně viditelnosti, forku nebo úniku – proto nižší závažnost.

## Postup

1. V aktuálních souborech výraz nebo cestu nahraď neutrální hodnotou (`User`, `projekty`, `git.example.ts.net`) nebo proměnnou (`$HOME`, `~`).
2. Metadata odstraň: obrázky `exiftool -gps:all= foto.jpg` (nebo export bez metadat v editoru), PDF a dokumenty uložením bez osobních údajů (Office: Soubor → Informace → Zkontrolovat dokument).
3. Výskyt jen v historii zmizí až přepisem historie (`git filter-repo --replace-text`); u veřejného repa počítej s tím, že kopie už existují.
4. Neodstranitelné výskyty (vlastní jméno v `LICENSE`) přidej do allowlistu. Otisk nálezu neobsahuje výraz ani jeho hash, jen jeho pořadí v `my_terms` a cestu souboru – když výrazy v `my_terms` přeřadíš, záznamy v allowlistu je potřeba obnovit. U cesty do domovské složky je v otisku první písmeno jména a pořadí jména se stejným písmenem v souboru (`n***`, `n***#2`).
