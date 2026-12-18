# forge-security-alerts – Otevřené bezpečnostní alerty

**Kategorie:** Hosting · **Severity:** HIGH (secret scanning), MED (Dependabot, code scanning) · **Automatická oprava:** ne

## Co kontrola hledá

Počet otevřených alertů Dependabot, secret scanning a code scanning na GitHubu (pokud k nim token má přístup). Repo bez analýzy code scanningu nebo bez oprávnění tokenu se u dané části přeskočí. Když API odpoví, že jsou alerty v repu vypnuté, kontrola se přeskočí s tímto důvodem (ne „token nemá oprávnění“); samotné vypnutí hlásí `forge-security-features`. Ostatní hostingy alerty přes API neposkytují – kontrola je přeskočena.

## Proč to vadí

Hosting už problém našel; neřešený alert je známá díra.

## Postup

1. Projdi alerty na webu hostingu a vyřeš je (aktualizace závislosti, rotace tajemství, oprava kódu).
