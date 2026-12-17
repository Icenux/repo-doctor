# code-risks – Rizikové vzory v PHP, Go, Javě, Kotlinu, Ruby a C#

**Kategorie:** Bezpečnost · **Severity:** MED · **Automatická oprava:** ne

## Co kontrola hledá

Čte zdrojáky po řádcích (bez testů a vendorovaného kódu; komentáře a řádky nad 1000 znaků se přeskakují) a hledá několik vzorů s nízkou mírou falešných poplachů:

- **PHP** (`*.php`, `*.phtml`): `eval()`; `system()`/`exec()`/`shell_exec()`/`passthru()`/`popen()`/`proc_open()` s proměnnou v příkazu (kromě řádků s `escapeshellarg`); `unserialize()` nad `$_GET`/`$_POST`/`$_REQUEST`/`$_COOKIE`; `CURLOPT_SSL_VERIFYPEER`/`CURLOPT_SSL_VERIFYHOST` nastavené na `false`/`0`.
- **Go**: `InsecureSkipVerify: true`; `exec.Command("sh", "-c", …)` (i `bash`, `CommandContext`).
- **Java a Kotlin** (`*.java`, `*.kt`, `*.kts`): `Runtime.getRuntime().exec("…" + x)`, příkaz přes `"sh", "-c"`; `NoopHostnameVerifier`, `AllowAllHostnameVerifier`, `InsecureTrustManagerFactory`, `hostnameVerifier { _, _ -> true }`.
- **Ruby** (`*.rb`, `*.rake`): `system`/`exec`/`spawn`/`IO.popen`/`Open3` s interpolací `#{}` v řetězci, zpětné apostrofy s `#{}`; `eval` s `params`/`request`/`cookies`; `OpenSSL::SSL::VERIFY_NONE`.
- **C#**: `ServerCertificateCustomValidationCallback = (…) => true`, `DangerousAcceptAnyServerCertificateValidator`; `Process.Start("cmd.exe", "…" + x)` (i `powershell`, `sh`, `bash`).

Jeden nález na soubor a pravidlo, s prvním řádkem a počtem výskytů; nad 50 nálezů se přidá nález „Nekompletní sken“.

Každý nález nese pravidlo (`kind`, stejný název jako v klíči nálezu, např. `php-exec`); podle něj se stejné nálezy na kartě repa a v reportu seskupují do jednoho řádku, různá pravidla zůstávají zvlášť.

## Proč to vadí

Příkaz skládaný z proměnných přes shell je nejčastější cesta k vstřikování příkazů, `eval` a `unserialize` spustí cizí kód a vypnuté ověření TLS dovolí komukoli na síti číst a měnit provoz.

## Postup

1. Příkazy spouštěj se seznamem argumentů bez shellu (`exec.Command("git", arg)`, `ProcessBuilder("git", arg)`, `system("tar", "xf", file)`), v PHP aspoň přes `escapeshellarg()`.
2. Místo `eval`/`unserialize` použij JSON (`json_decode`, `JSON.parse`).
3. Ověření TLS nevypínej; pro vlastní certifikační autoritu přidej její certifikát do důvěryhodných.
4. Je-li použití záměrné a vstup důvěryhodný, dej nález do allowlistu a přidej komentář proč.
