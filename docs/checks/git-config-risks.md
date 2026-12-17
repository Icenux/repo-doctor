# git-config-risks – Rizikové nastavení lokálního gitu

**Kategorie:** Bezpečnost · **Severity:** MED · **Automatická oprava:** ne

## Co kontrola hledá

Čte lokální konfiguraci repa (`.git/config` včetně souborů z `include`) a složku `.git/hooks`:

- **Přihlašovací údaje v URL** (HIGH) – `remote.*.url`, `remote.*.pushurl` a `url.*.insteadOf` s heslem nebo tokenem (`https://user:heslo@…`, `https://<token>@…`). Zpráva ukazuje URL vždy bez přihlašovací části.
- **Vypnuté ověření certifikátu** (MED) – `http.sslVerify = false` (i prázdná hodnota `sslVerify =`), i pro konkrétní URL (`http.<url>.sslVerify`). Volba zapsaná bez `=` (`sslVerify` na samostatném řádku) je pro git zapnutá a nehlásí se.
- **Volby, které spouštějí příkazy** (MED) – `core.fsmonitor` s programem (vestavěný `true` je v pořádku), `core.sshCommand`, `core.pager`, `core.editor`, `core.askpass`, `core.alternateRefsCommand`, `diff.external`, filtry (`filter.*.clean/smudge/process`, kromě filtru git-lfs), `diff.*.textconv/command`, `merge.*.driver`, `remote.*.uploadpack/receivepack` a `credential.helper` v lokální konfiguraci. Neohlásí se `core.editor` s holým názvem běžného editoru (`vim`, `nvim`, `nano`, `emacs`, `micro`, `hx`… – přesně název, bez voleb, cesty a znaků shellu; `vim -c '!…'`, `sh -c …` nebo `./vim` se hlásí) a ovladač merge s hodnotou přesně `true` (ustálené `merge=ours`) nebo `false` – ty nic cizího nespustí.
- **`credential.helper = store`** (MED) – hesla a tokeny v čistém textu v `~/.git-credentials`, s volbou `store --file=<cesta>` v uvedeném souboru; platí i pro `credential.<url>.helper`.
- **`core.hooksPath`** v lokální konfiguraci (LOW) – git spouští hooky z jiné složky.
- **Aktivní hooky** v `.git/hooks` (LOW) – spustitelné soubory bez přípony `.sample`, které nenainstaloval repo-doctor (`repo-doctor guard`), framework pre-commit ani git-lfs. Je-li nastavený `core.hooksPath`, složku `.git/hooks` git nepoužívá a kontrola ji nehlásí.

Hodnoty se jen čtou přes `git config --local --list`, nic se nespouští. Globální konfiguraci uživatele kontrola nehodnotí. U repa jen na hostingu (kopie v mezipaměti) se kontrola přeskočí – týká se lokálního klonu.

## Proč to vadí

repo-doctor tyto volby při svých voláních gitu neutralizuje, ale běžný `git` uživatele je použije: `git status` spustí `core.fsmonitor`, checkout spustí filtr nebo hook `post-checkout`, push spustí `core.sshCommand`. Repo rozbalené z cizího archivu (s `.git`) nebo složka, do které zapisoval jiný program, tak může spustit cizí kód. Token v URL remotu leží v čistém textu, dostane se do záloh a git ho ukazuje v chybových hláškách. Bez ověření certifikátu může kdokoli na síti podvrhnout server a měnit stažený kód.

## Postup

1. Token z URL odeber: `git remote set-url origin https://host/vlastnik/repo.git`, přihlášení nech na credential helperu klíčenky (`libsecret`, `osxkeychain`) nebo SSH klíči. Uniklý token na hostingu zneplatni.
2. `http.sslVerify` vrať: `git config --local --unset http.sslVerify`; u vlastního certifikátu nastav `http.sslCAInfo`.
3. Neznámé volby spouštějící příkazy odstraň: `git config --local --unset <klíč>` (nebo ruční úprava `.git/config`).
4. `credential.helper store` nahraď klíčenkou a smaž `~/.git-credentials`.
5. Neznámý hook si přečti a nepotřebuješ-li ho, smaž ho z `.git/hooks`.
6. Je-li nastavení záměrné, nález potlač přes allowlist.
