# forge-actions-settings – Riziková nastavení GitHub Actions

**Kategorie:** Hosting · **Severity:** MED (práva tokenu, schvalování PR), LOW (běhy z forků) · **Automatická oprava:** ne

## Co kontrola hledá

U repa s workflow v `.github/workflows/` zjistí nastavení Actions na GitHubu:

- `GITHUB_TOKEN` má ve výchozím stavu právo zápisu (Workflow permissions: Read and write),
- workflow smí schvalovat pull requesty (Allow GitHub Actions to create and approve pull requests),
- u veřejného repa: běhy z forků se schvalují jen u úplně nových účtů GitHubu (nejslabší volba).

Nastavení vidí jen správce repa; s tokenem bez těchto práv se kontrola přeskočí s důvodem. Ostatní hostingy tato nastavení přes API nenabízejí.

## Proč to vadí

Workflow bez `permissions:` dostane token s právem zápisu – zranitelná nebo kompromitovaná akce pak může měnit kód, tagy i vydání. Workflow, které schvaluje PR, obejde povinné review. Slabé schvalování běhů z forků spustí cizí kód z PR bez kontroly, jakmile má útočník starší účet.

## Postup

1. Settings → Actions → General.
2. Workflow permissions: „Read repository contents and packages permissions“, vypni schvalování PR z Actions.
3. U veřejného repa nastav „Require approval for first-time contributors“ nebo „for all outside collaborators“.
4. Workflow, které zápis potřebují, ho dostanou výslovně přes `permissions:`.
