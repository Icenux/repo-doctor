# unsigned-commits – Nepodepsané commity a tagy na výchozí větvi

**Kategorie:** Bezpečnost · **Severity:** LOW · **Automatická oprava:** ne

## Co kontrola hledá

Posledních 100 commitů výchozí větve a všechny tagy, lokálně a bez sítě. Hlásí nepodepsané commity, když repo podepisování zavedlo (část commitů podepsaná je) nebo když podpisy vyžaduje ochrana větve na hostingu. Tagy hlásí, když jsou některé podepsané a jiné ne (odlehčený tag podepsaný být nemůže). Repo, které nepodepisuje vůbec a hosting podpisy nevyžaduje, se nehlásí.

Kontrola jen zjišťuje, jestli commit nebo tag podpis má (GPG, SSH i X.509) – podpis neověřuje a nespouští `gpg` ani `ssh-keygen`.

## Proč to vadí

Podpis dokládá, že commit nebo vydání opravdu pochází od tebe. Když jsou v historii podepsané i nepodepsané commity, nepodepsaný může být podvržený (jméno a e-mail autora si nastaví kdokoli) a nikdo si toho nevšimne.

## Postup

1. Zapni podepisování: `git config commit.gpgsign true` a `git config tag.gpgSign true` (s `gpg.format = ssh` stačí SSH klíč).
2. Klíč přidej na hosting jako podpisový, aby commity ukazoval jako ověřené.
3. Starší nepodepsané commity v publikované historii nepřepisuj – nález pro ně přidej do allowlistu.
