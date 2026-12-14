# docker-hygiene – Hygiena Dockerfile

**Kategorie:** Bezpečnost · **Severity:** MED (tajemství v ENV/ARG HIGH) · **Automatická oprava:** jen `.dockerignore`

## Co kontrola hledá

Kontroluje Dockerfile: `FROM` bez tagu nebo s `:latest`, běh pod rootem (ve finální fázi chybí `USER`), tajemství v `ENV`/`ARG`, `ADD` z URL, `chmod 777` (LOW), stahování bez ověření certifikátu v `RUN` (`curl -k`, `--insecure`, `wget --no-check-certificate`), `EXPOSE 22` (LOW) a chybějící `.dockerignore`.

## Proč to vadí

Plovoucí tagy rozbijí reprodukovatelnost, root v kontejneru zvětšuje dopad průniku, `ENV` s heslem zůstane ve vrstvách image a bez `.dockerignore` se do build contextu dostane `.git` i `.env`. Soubory s právy 777 může přepsat kterýkoli proces v kontejneru, stažení bez ověření certifikátu jde na cestě podvrhnout a SSH server v kontejneru je zbytečný vstup navíc.

## Postup

1. Připni verzi image (`python:3.12-slim`, ideálně i digest `@sha256:…`).
2. Přidej neprivilegovaného uživatele (`RUN useradd -r app` + `USER app`).
3. Tajemství předávej za běhu nebo přes `RUN --mount=type=secret`.
4. `ADD https://…` nahraď `RUN curl` s ověřením kontrolního součtu; `-k` a `--no-check-certificate` odeber (vlastní certifikační autoritu přidej do image).
5. Místo `chmod 777` nastav vlastníka (`COPY --chown=app`) a jen nutná práva; místo SSH použij `docker exec`.
6. Oprava (`f`) přidá jen `.dockerignore`; úpravy Dockerfile jsou návrh.
