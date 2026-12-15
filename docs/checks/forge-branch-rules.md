# forge-branch-rules – Slabá ochrana výchozí větve

**Kategorie:** Hosting · **Severity:** MED (force push, smazání), LOW (review, CI, obcházení správcem, tagy) · **Automatická oprava:** ne

## Co kontrola hledá

U chráněné výchozí větve zjistí, co ochrana skutečně vynucuje – klasickou ochranu větve i pravidla z rulesets dohromady:

- force push (přepsání historie) a smazání větve jsou povolené,
- změny nevyžadují schválení v review,
- merge nevyžaduje úspěšné CI,
- správci repa ochranu obejdou (GitHub „Do not allow bypassing“, Forgejo/Gitea „blokovat přepsání správcem“),
- tagy nejsou chráněné, ačkoli repo tagy (vydání) má.

Větev bez jakékoli ochrany hlásí `forge-no-branch-protection`. Nastavení ochrany vidí na GitHubu, Gitea/Forgejo i GitLabu jen správce repa (GitLab: maintainer) – s tokenem bez těchto práv se kontrola přeskočí s důvodem; pravidla z rulesets na GitHubu vidí každý se čtením repa. GitLab povinné schválení a podpisy nabízí jen v placených verzích, ty zůstávají neznámé; „povinné CI“ je u GitLabu volba „merge jen po úspěšné pipeline“.

## Proč to vadí

Ochrana, která povoluje force push nebo smazání, nebrání přepsání historie – stačí jeden ukradený token nebo omyl. Bez povinného review a CI se do výchozí větve dostane cokoli, co projde jedním účtem. Nechráněný tag vydání jde přesunout na jiný commit, takže se pod stejným číslem verze objeví jiný kód.

## Postup

1. Nastavení repa → Branches / Rules (GitHub), Nastavení → Větve (Forgejo/Gitea), Settings → Repository → Protected branches (GitLab).
2. Zakaž force push a mazání, zapni povinné review a povinné kontroly CI a nenech správce pravidla obcházet.
3. Ochranu tagů nastav rulesetem s cílem „tag“ (GitHub), ochranou tagů (Forgejo/Gitea) nebo Protected tags (GitLab), např. pro `v*`.
4. U repa, kde pracuješ sám, je povinné review zbytečné – nález přidej do allowlistu.
