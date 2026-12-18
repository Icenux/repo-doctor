# forge-mirror-drift – Lokální výchozí branche se liší od hostingu

**Kategorie:** Hosting · **Severity:** LOW · **Automatická oprava:** ne

## Co kontrola hledá

Porovná název výchozí branche a její poslední commit lokálně a na hostingu (jen přes API, bez fetch). Lokální náskok hlásí `unpushed`. Když je lokální větev jen pozadu za staženým upstreamem (`origin/main`) a ten odpovídá hostingu, chybí jen pull – to hlásí jednou `default-branch-behind`. Tady zůstává rozdíl názvu, hosting napřed před tím, co znají lokální refs (chybí fetch), a rozjeté větve (lokálně napřed i pozadu).

## Proč to vadí

Pracuješ nad jiným stavem, než je na hostingu (typicky přejmenované `master` → `main`).

## Postup

1. `git fetch` a `git pull --ff-only`.
2. Při přejmenování: `git branch -m master main && git branch -u origin/main main && git remote set-head origin -a`.
