# forge-access – Přístupy k repu: deploy klíče, webhooky, spolupracovníci

**Kategorie:** Hosting · **Severity:** MED (deploy klíč se zápisem, webhook přes http nebo bez ověření certifikátu), LOW (webhook bez secretu, externí spolupracovníci) · **Automatická oprava:** ne

## Co kontrola hledá

- deploy klíče s právem zápisu (push),
- aktivní webhooky, které posílají data přes `http`, neověřují certifikát nebo nemají secret (GitHub; Gitea/Forgejo ani GitLab secret přes API neprozradí, ověření certifikátu hlásí jen GitLab),
- externí spolupracovníci s právem zápisu nebo správy (GitHub – lidé mimo organizaci, u osobního repa všichni přizvaní).

Z adresy webhooku se ukládá a ukazuje jen schéma a host – cesta a parametry můžou obsahovat tajemství. Tato nastavení vidí jen správce repa (GitLab: maintainer); s tokenem bez těchto práv se kontrola přeskočí s důvodem.

## Proč to vadí

Deploy klíč se zápisem je trvalý přístup k pushi, který nepatří žádnému člověku – po úniku (např. ze serveru) jde přepsat kód. Webhook přes `http` nebo bez ověření certifikátu posílá obsah repa a událostí čitelně komukoli po cestě; bez secretu příjemce nepozná podvržený požadavek. Zapomenutý spolupracovník s právem zápisu je přístup navíc, který už nikdo nehlídá.

## Postup

1. Nastavení repa → Deploy keys: klíčům, které jen stahují, odeber právo zápisu, nepoužívané smaž.
2. Webhooks: přepni adresu na `https`, zapni ověření certifikátu a nastav secret.
3. Collaborators: odeber lidi, kteří přístup už nepotřebují, ostatním dej nejnižší potřebné právo.
