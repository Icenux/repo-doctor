# email-exposure – Osobní e-mail v historii veřejného repa

**Kategorie:** Bezpečnost · **Severity:** MEDIUM · **Automatická oprava:** ano (jen lokálně `.git/config`)

## Co kontrola hledá

U repozitářů, které jsou na hostingu **veřejné** (stejné zjištění jako u `public-sensitive`), projde e-maily autorů a commiterů v publikované historii (remote-tracking větve i tagy – commit dostupný jen z vydání je taky veřejný; nejvýš 20 000 commitů). Hlásí jen **tvoje** adresy:

- **jistě tvoje** (MEDIUM): adresa z `git config --global user.email`, adresy z volby `my_emails` v konfiguraci a adresy u běžných poskytovatelů pošty (Gmail, Proton, Seznam…) u commitů s tvým jménem,
- **nejspíš tvoje** (LOW, jistota „pravděpodobné“, zvláštní nález „Další osobní adresa“): adresa na jiné doméně (pracovní, vlastní), která se v historii objevuje **jen** pod tvými jmény.

Tvoje jména jsou `user.name`, login z tvé `noreply` adresy hostingu a jména u commitů s tvou adresou nebo `noreply` adresou; jména se porovnávají bez diakritiky, velikosti písmen a oddělovačů (`Jan Novák` = `jan-novak`). Adresa, kterou používá i někdo s jiným jménem (sdílená adresa týmu, cizí přispěvatel), se nehlásí. `noreply` adresy hostingů a roboti (`dependabot[bot]`…) se nehlásí. Není-li adresa nejspíš tvoje, přidej nález do allowlistu. E-mail je ve výstupu vždy maskovaný (`u***@user.abc`).

## Proč to vadí

Adresa v historii veřejného repa je dostupná komukoli (`git log`, API hostingu) – sbírají ji spammeři a dá se spojit s tvými dalšími účty.

## Co udělá léčba

1. Zapíše noreply adresu hostingu do `user.email` v `.git/config` tohoto repa; nic necommituje a historii nemění.

## Co zbývá na tobě

1. Starší commity adresu dál obsahují – přepis historie repo-doctor nedělá (postup je níže). Při přepisu zahrň do mapy všechny nahlášené adresy, nejen tu z `user.email`.

## Postup

1. Na hostingu zapni skrývání e-mailu a použij `noreply` adresu: GitHub → Settings → Emails → *Keep my email addresses private* (adresa `ID+login@users.noreply.github.com`), GitLab → Preferences → *Commit email* → private, Gitea/Forgejo → Nastavení → *Skrýt e-mailovou adresu*.
2. Nastav ji pro nové commity: `git config --global user.email <noreply-adresa>` (všude), nebo jen v tomto repu přes léčbu – repo-doctor zapíše `user.email` do `.git/config`, nic necommituje.
3. Starou historii jde přepsat (`git filter-repo --mailmap mapa.txt` a force push), ale **rozbije to forky, klony ostatních a odkazy na commity**. repo-doctor to nikdy nedělá sám; zvaž, jestli to za to stojí.
