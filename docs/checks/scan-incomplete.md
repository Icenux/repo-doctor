# scan-incomplete – Nekompletní sken

**Kategorie:** Údržba · **Severity:** LOW · **Automatická oprava:** ne

## Co kontrola hledá

Kontrola historie (tajemství, velké soubory) nestihla doběhnout v časovém limitu `limits.history_timeout_s` a byla korektně přerušena. Skener tajemství tu hlásí i soubory, které prohledat neumí: archivy a balíčky (`.zip`, `.tar.gz`, `.jar`, `.whl`…) a textové soubory větší než `limits.max_file_kb`.

## Proč to vadí

Výsledek dané kontroly nemusí být úplný – nález v nedoběhnuté části historie mohl zůstat skrytý.

## Postup

1. Zvyš `limits.history_timeout_s` v `config.toml` nebo v `.repo-doctor.toml` daného repa.
2. Případně nainstaluj `gitleaks`, který je na velkých repech rychlejší.
3. Archiv s tajemstvími nepatří do repa; u souborů nad limit zvyš `limits.max_file_kb`, nebo nález s důvodem přidej do allowlistu.
