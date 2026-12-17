# runtime-unpinned – Nepřipnutá verze jazyka

**Kategorie:** Údržba · **Severity:** LOW (verze bez podpory MED) · **Automatická oprava:** ano

## Co kontrola hledá

Platí pro Python a Node projekty s aspoň 5 zdrojovými soubory. Python: hledá `requires-python` v `pyproject.toml`, `python_requires` v `setup.cfg`/`setup.py`, `python_version` v `Pipfile`, soubory `.python-version`, `runtime.txt`, `.tool-versions`, `mise.toml`. Node: `engines` nebo `volta` v `package.json`, `.nvmrc`, `.node-version`, `.tool-versions`, `mise.toml`.

Navíc hlásí **připnutou verzi jazyka bez podpory** (MED) – `.python-version`, `runtime.txt`, `python_version` v `Pipfile`, `.nvmrc`, `.node-version`, `engines.node` s jednou řadou (`16`, `16.x`, `^16`; rozsah `>=16` ne), `.tool-versions` a `mise.toml`. Data o konci podpory jsou v přibalené tabulce (`data/eol.json`), kontrola funguje offline; tabulka se aktualizuje s vydáním repo-doctoru. Tato část platí bez ohledu na počet zdrojových souborů.

## Proč to vadí

Bez určené verze jazyka funguje projekt „u mě“, na CI nebo u kolegy se stáhne jiná verze a chování se liší. Instalace na příliš starém interpretu pak končí nesrozumitelnou chybou. Verze bez podpory už nedostává bezpečnostní opravy – známé zranitelnosti interpretu zůstanou otevřené.

## Co udělá léčba

1. Připne verzi jazyka (`.python-version`, `.nvmrc`…) podle Dockerfile, jinak nejnovější řady s podporou.

## Co zbývá na tobě

1. Zkontroluj, že verze odpovídá té, na které projekt vyvíjíš a testuješ.

## Postup

1. Python: `requires-python = ">=3.12"` v `pyproject.toml`, případně `.python-version`.
2. Node: `"engines": {"node": ">=20"}` v `package.json` nebo `.nvmrc`.
3. Stejnou verzi nastav v CI.
4. Z verze bez podpory přejdi na podporovanou řadu a připnutí uprav všude (`.python-version`, `.nvmrc`, CI, Dockerfile).
5. Léčba (`f`, `repo-doctor fix`) přidá `.python-version` nebo `.nvmrc` s verzí z `FROM python:…`/`FROM node:…` v Dockerfile, jinak s nejnovější řadou s podporou, která je venku aspoň rok (u Node sudá LTS řada venku aspoň půl roku). Verzi bez podpory léčba nemění – přechod na novou řadu potřebuje testy.
