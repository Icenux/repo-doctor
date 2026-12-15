# license-missing – Chybí licence

**Kategorie:** Údržba · **Severity:** LOW · **Automatická oprava:** ano

## Co kontrola hledá

V kořeni repozitáře chybí `LICENSE`, `LICENCE`, `COPYING` nebo `UNLICENSE`.

## Proč to vadí

Kód bez licence nesmí nikdo legálně použít – ani když je repo veřejné.

## Co udělá léčba

1. Přidá soubor `LICENSE` s licencí, kterou vybereš (MIT, Apache-2.0…), a se jménem autora z gitu.

## Postup

1. Oprava (`f`) přidá licenci podle `license` v konfiguraci (výchozí MIT; dále ISC, BSD-2-Clause, Unlicense).
2. Jméno se bere z `git config user.name`, rok z aktuálního data.
