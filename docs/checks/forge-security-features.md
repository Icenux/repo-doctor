# forge-security-features – Vypnuté bezpečnostní funkce hostingu

**Kategorie:** Hosting · **Severity:** MED (Dependabot alerty, secret scanning), LOW (push protection) · **Automatická oprava:** ne

## Co kontrola hledá

Na GitHubu zjistí, jestli má repo zapnuté:

- Dependabot alerty (zranitelné závislosti),
- secret scanning a push protection – jen u veřejných rep, kde jsou zdarma (u privátních je to placená funkce GitHub Advanced Security a nehlásí se).

Nastavení vidí jen správce repa; s tokenem bez těchto práv se kontrola přeskočí s důvodem. Gitea, Forgejo ani GitLab (zdarma) tyto funkce přes API nenabízejí – kontrola se přeskočí.

## Proč to vadí

Vypnuté funkce znamenají, že se o zranitelné závislosti nebo uniklém tokenu nedozvíš, i když je hosting umí najít zadarmo. Push protection zastaví push s tajemstvím dřív, než se dostane do historie.

## Postup

1. Settings → Code security (Security & analysis) na GitHubu.
2. Zapni Dependabot alerts, Secret scanning a Push protection.
