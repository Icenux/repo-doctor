# python-risks – Risky patterns in Python

**Category:** Security · **Severity:** MED (some rules LOW) · **Automatic fix:** no

## What the check looks for

Parses `*.py` files (`ast.parse`, nothing is executed or imported) and looks for: `eval()`/`exec()` with a non-constant argument, `shell=True`, `os.system()`/`os.popen()`, `pickle.load(s)`/`marshal.load(s)`, `yaml.load()` without `SafeLoader`, `verify=False`, `app.run(debug=True)`, SQL for `execute()`/`executemany()`/`raw()` composed from variables (f-string, `%`, `+` – also with text after the variable, `.format()` on text starting with `SELECT`/`INSERT`/`UPDATE`/`DELETE`…, also wrapped in SQLAlchemy `text(…)`); a query with parameters into which only placeholders are inserted (`IN ({placeholders})`, `",".join("?" * len(ids))`) is not reported, `hashlib.md5`/`sha1` over a variable holding a password (`password`, `pwd`), functions of the `random` module assigned to a variable holding a token, secret, password or salt, `extractall()` without `filter=` in a file that imports `tarfile` (not for `zipfile` – it trims paths outside the target itself; a variable from `zf = zipfile.ZipFile(…)` or `with ZipFile(…) as zf` is recognised too), Jinja2 `Environment`/`Template` with `autoescape=False`, paramiko `AutoAddPolicy`/`WarningPolicy`, `ssl._create_unverified_context` and `ssl.CERT_NONE`, a hard-coded `SECRET_KEY`/`JWT_SECRET`/`app.secret_key` (at least 8 characters, without placeholder values such as `change-me`) (all MED), further a bind to `0.0.0.0` (`app.run(host="0.0.0.0")`, `sock.bind(("0.0.0.0", port))`, LOW), bare `except:`, `breakpoint()`/`pdb.set_trace()`, `tempfile.mktemp()` and `DEBUG = True` in a `settings*.py` file (LOW). Tests (`tests/`, `test_*.py`) and vendored code (`node_modules`, `vendor`, `.venv`) are skipped. One finding per file and rule, with the first line and the number of occurrences; above 50 findings an "Incomplete scan" finding is added.

A file that cannot be parsed (conflict markers `<<<<<<<`, a typo) goes through a fallback line-by-line search for the worst patterns (`eval(`/`exec(` with a non-constant argument, `shell=True`, `os.system`/`os.popen`, `pickle`/`marshal.load(s)`, `verify=False`) and is also reported as `scan-incomplete` with the list of files, because the other rules were not applied to it. Templates (`{{ … }}`, `{% … %}`, cookiecutter folders) are skipped silently: the generated code is what gets checked. Python 2 (`print "…"`, `except X, e:`) only goes through the fallback search, without a `scan-incomplete` finding.

Each finding carries its rule (`kind`, the same name as in the finding key, e.g. `sql-concat`); identical findings are grouped into one row on the repo card and in the report by it, different rules stay apart.

## Why it matters

These patterns are the most common route to command injection, code execution when loading data, or eavesdropping through disabled TLS. Debugging leftovers and bare `except:` hide errors nobody then sees.

## Steps

1. Replace `shell=True` with an argument list: `subprocess.run(["ls", path], check=True)`.
2. Use `ast.literal_eval`, JSON and `yaml.safe_load` instead of `eval`/`pickle`/`yaml.load`.
3. Write SQL with parameters (`cur.execute("… WHERE id = ?", (id,))`), hash passwords with bcrypt/scrypt/argon2, take tokens from the `secrets` module, `SECRET_KEY` from an environment variable, and extract `tarfile` archives with `filter="data"`.
4. If the use is intentional and the input trusted, add the finding to the allowlist and comment why.
