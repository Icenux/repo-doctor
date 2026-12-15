# no-remote – Repo bez remote (bez zálohy)

**Kategorie:** Stav gitu · **Severity:** MED od 20 commitů, jinak LOW · **Automatická oprava:** ne

## Co kontrola hledá

Repozitář s alespoň jedním commitem nemá žádný remote. Repo s méně než 20 commity (začínající projekt, pokus) se hlásí jako LOW, větší jako MED – čím víc práce, tím větší ztráta při výpadku disku.

## Proč to vadí

Bez remote neexistuje žádná záloha mimo tento disk.

## Postup

1. Vytvoř repo na hostingu a přidej remote: `git remote add origin <url>` a `git push -u origin main`.
