# python-risks – Rizikové vzory v Pythonu

**Kategorie:** Bezpečnost · **Severity:** MED (některá pravidla LOW) · **Automatická oprava:** ne

## Co kontrola hledá

Parsuje `*.py` soubory (`ast.parse`, nic se nespouští ani neimportuje) a hledá: `eval()`/`exec()` s nekonstantním argumentem, `shell=True`, `os.system()`/`os.popen()`, `pickle.load(s)`/`marshal.load(s)`, `yaml.load()` bez `SafeLoader`, `verify=False`, `app.run(debug=True)`, SQL pro `execute()`/`executemany()`/`raw()` skládané z proměnných (f-string, `%`, `+` – i s textem za proměnnou, `.format()` u textu začínajícího `SELECT`/`INSERT`/`UPDATE`/`DELETE`…, i zabalené v `text(…)` ze SQLAlchemy); nehlásí se dotaz s parametry, do kterého se vkládají jen zástupné znaky (`IN ({placeholders})`, `",".join("?" * len(ids))`), `hashlib.md5`/`sha1` nad proměnnou s heslem (`password`, `pwd`), funkce modulu `random` přiřazené do proměnné s tokenem, tajemstvím, heslem nebo solí, `extractall()` bez `filter=` v souboru, který importuje `tarfile` (u `zipfile` ne – ten cesty mimo cíl ořízne sám; pozná se i proměnná z `zf = zipfile.ZipFile(…)` nebo `with ZipFile(…) as zf`), Jinja2 `Environment`/`Template` s `autoescape=False`, paramiko `AutoAddPolicy`/`WarningPolicy`, `ssl._create_unverified_context` a `ssl.CERT_NONE`, natvrdo zapsaný `SECRET_KEY`/`JWT_SECRET`/`app.secret_key` (aspoň 8 znaků, bez zástupných hodnot jako `change-me`) (všechno MED), dále bind na `0.0.0.0` (`app.run(host="0.0.0.0")`, `sock.bind(("0.0.0.0", port))`, LOW), holé `except:`, `breakpoint()`/`pdb.set_trace()`, `tempfile.mktemp()` a `DEBUG = True` v souboru `settings*.py` (LOW). Testy (`tests/`, `test_*.py`) a vendorovaný kód (`node_modules`, `vendor`, `.venv`) se přeskakují. Jeden nález na soubor a pravidlo, s prvním řádkem a počtem výskytů; nad 50 nálezů se přidá nález „Nekompletní sken“.

Soubor, který nejde naparsovat (konfliktní značky `<<<<<<<`, překlep), projde záložní hledání nejhorších vzorů po řádcích (`eval(`/`exec(` s nekonstantním argumentem, `shell=True`, `os.system`/`os.popen`, `pickle`/`marshal.load(s)`, `verify=False`) a navíc se ohlásí jako `scan-incomplete` se seznamem souborů, protože ostatní pravidla se na něj nepoužila. Šablony (`{{ … }}`, `{% … %}`, složky cookiecutteru) se přeskakují tiše: kontroluje se až vygenerovaný kód. Python 2 (`print "…"`, `except X, e:`) projde jen záložní hledání, bez nálezu `scan-incomplete`.

Každý nález nese pravidlo (`kind`, stejný název jako v klíči nálezu, např. `sql-concat`); podle něj se stejné nálezy na kartě repa a v reportu seskupují do jednoho řádku, různá pravidla zůstávají zvlášť.

## Proč to vadí

Tyhle vzory jsou nejčastější cesta k vstřikování příkazů, spuštění cizího kódu při načtení dat nebo odposlechu přes vypnuté TLS. Ladicí zbytky a holé `except:` schovají chyby, které pak nikdo nevidí.

## Postup

1. Nahraď `shell=True` seznamem argumentů: `subprocess.run(["ls", path], check=True)`.
2. Místo `eval`/`pickle`/`yaml.load` použij `ast.literal_eval`, JSON a `yaml.safe_load`.
3. SQL piš s parametry (`cur.execute("… WHERE id = ?", (id,))`), hesla hashuj přes bcrypt/scrypt/argon2, tokeny ber z modulu `secrets`, `SECRET_KEY` z proměnné prostředí a `tarfile` rozbaluj s `filter="data"`.
4. Je-li použití záměrné a vstup důvěryhodný, dej nález do allowlistu a přidej komentář proč.
