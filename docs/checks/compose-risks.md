# compose-risks – Rizikové nastavení Docker Compose

**Kategorie:** Bezpečnost · **Severity:** MED · **Automatická oprava:** jen port databáze na `127.0.0.1` (krátký zápis)

## Co kontrola hledá

Parsuje soubory `docker-compose*.yml`, `compose*.yaml` (`yaml.safe_load`) a u každé služby hledá: `privileged: true`, připojený `docker.sock`, `network_mode: host`, `cap_add: ALL` nebo `SYS_ADMIN` a port databáze či cache (3306, 5432, 6379, 27017, 9200, 11211…) zveřejněný na všech rozhraních, tedy bez `127.0.0.1:`. Dále `pid: host`, `security_opt` s `seccomp:unconfined` nebo `apparmor:unconfined`, připojený kořen hostitele (`/`), heslo nebo token natvrdo v `environment:` (HIGH; odkazy `${…}`, cesty a `*_FILE` se nehlásí) a image bez tagu nebo s `:latest` (LOW; služby s `build:` se nehlásí). Dockerfile řeší kontrola `docker-hygiene`.

Soubor Compose, který není platný YAML (konfliktní značky, chybné odsazení), se ohlásí jako `scan-incomplete` se seznamem souborů, aby repo nevypadalo prověřené. Šablony s `{{ … }}` se přeskakují.

Každý nález nese pravidlo (`kind`, stejný název jako v klíči nálezu, např. `db-exposed`); podle něj se stejné nálezy na kartě repa a v reportu seskupují do jednoho řádku, různá pravidla zůstávají zvlášť.

## Proč to vadí

Privilegovaný kontejner nebo `docker.sock` dávají kontejneru v praxi root na hostiteli; kdo prolomí aplikaci, ovládne celý stroj. Databáze otevřená na všech rozhraních je na veřejném serveru dostupná celému internetu. `pid: host`, vypnutý seccomp a připojený kořen disku ruší izolaci kontejneru stejně jako `privileged`. Heslo v `environment:` je v repu v čistém textu a `docker inspect` ho ukáže každému.

## Co udělá léčba

1. Přepíše krátký zápis portu databáze (`- "5432:5432"`) na `"127.0.0.1:5432:5432"`.
2. Nový soubor znovu načte a ověří, že databázi ven nezveřejňuje a služby zůstaly stejné.

## Co zbývá na tobě

1. Dlouhý zápis portu, porty z proměnných a ostatní pravidla (privileged, docker.sock, síť hostitele) uprav ručně.

## Postup

1. Odeber `privileged`; potřebuje-li služba jedno právo, dej jen konkrétní `cap_add`.
2. Port databáze zveřejni jen na loopbacku: `"127.0.0.1:5432:5432"`, nebo ho nezveřejňuj a připoj služby do společné sítě.
3. `docker.sock` připojuj jen tam, kde je to nezbytné (a raději přes socket-proxy).
4. Hesla přesuň do `.env` (mimo git) a odkazuj na ně přes `${PROMENNA}`, nebo použij `secrets:`.
5. Image připni na verzi (`postgres:16`, ideálně s digestem).
6. Léčba (`f`, `repo-doctor fix`) přepíše krátký zápis portu databáze (`- "5432:5432"`) na `"127.0.0.1:5432:5432"` a ověří, že nový soubor databázi ven nezveřejňuje. Opravitelné jsou jen služby, u kterých to jde; ostatní služby ve stejném souboru opravu neblokují a náhled u nich napíše proč. Dlouhý zápis (`host_ip: 127.0.0.1`) a seznam portů na jednom řádku (`ports: ["3306:3306"]`) zůstávají ruční; ostatní pravidla mění chování služby, proto je oprava nenabízí.
