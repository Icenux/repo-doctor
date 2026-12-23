# code-risks – Risky patterns in PHP, Go, Java, Kotlin, Ruby and C#

**Category:** Security · **Severity:** MED · **Automatic fix:** no

## What the check looks for

Reads source files line by line (without tests and vendored code; comments and lines over 1000 characters are skipped) and looks for a few patterns with a low false positive rate:

- **PHP** (`*.php`, `*.phtml`): `eval()`; `system()`/`exec()`/`shell_exec()`/`passthru()`/`popen()`/`proc_open()` with a variable in the command (except lines with `escapeshellarg`); `unserialize()` of `$_GET`/`$_POST`/`$_REQUEST`/`$_COOKIE`; `CURLOPT_SSL_VERIFYPEER`/`CURLOPT_SSL_VERIFYHOST` set to `false`/`0`.
- **Go**: `InsecureSkipVerify: true`; `exec.Command("sh", "-c", …)` (also `bash`, `CommandContext`).
- **Java and Kotlin** (`*.java`, `*.kt`, `*.kts`): `Runtime.getRuntime().exec("…" + x)`, a command through `"sh", "-c"`; `NoopHostnameVerifier`, `AllowAllHostnameVerifier`, `InsecureTrustManagerFactory`, `hostnameVerifier { _, _ -> true }`.
- **Ruby** (`*.rb`, `*.rake`): `system`/`exec`/`spawn`/`IO.popen`/`Open3` with `#{}` interpolation in the string, backticks with `#{}`; `eval` with `params`/`request`/`cookies`; `OpenSSL::SSL::VERIFY_NONE`.
- **C#**: `ServerCertificateCustomValidationCallback = (…) => true`, `DangerousAcceptAnyServerCertificateValidator`; `Process.Start("cmd.exe", "…" + x)` (also `powershell`, `sh`, `bash`).

One finding per file and rule, with the first line and the number of occurrences; above 50 findings an "Incomplete scan" finding is added.

Each finding carries its rule (`kind`, the same name as in the finding key, e.g. `php-exec`); identical findings are grouped into one row on the repo card and in the report by it, different rules stay apart.

## Why it matters

A command composed from variables and run through a shell is the most common path to command injection, `eval` and `unserialize` run foreign code, and disabled TLS verification lets anyone on the network read and change the traffic.

## Steps

1. Run commands with an argument list without a shell (`exec.Command("git", arg)`, `ProcessBuilder("git", arg)`, `system("tar", "xf", file)`), in PHP at least through `escapeshellarg()`.
2. Use JSON (`json_decode`, `JSON.parse`) instead of `eval`/`unserialize`.
3. Do not disable TLS verification; for your own certificate authority add its certificate to the trusted ones.
4. If the use is intentional and the input trusted, add the finding to the allowlist and comment why.
