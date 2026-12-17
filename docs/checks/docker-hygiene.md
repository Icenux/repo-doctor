# docker-hygiene – Hygiena Dockerfile

**Kategorie:** Bezpečnost · **Severity:** MED (tajemství v ENV/ARG HIGH) · **Automatická oprava:** `.dockerignore` a `USER` ve finální fázi

## Co kontrola hledá

Kontroluje Dockerfile: `FROM` bez tagu nebo s `:latest`, `FROM` s tagem bez digestu (LOW), základní image bez podpory (`python:3.8`, `node:16`, `ubuntu:18.04`, `debian:buster`, `alpine:3.18`, `centos:7` … podle přibalené tabulky `data/eol.json`, i s digestem, MED), `RUN curl … | sh`, běh pod rootem (ve finální fázi chybí `USER`), tajemství v `ENV`/`ARG`, `ADD` z URL, `chmod 777` (LOW), stahování bez ověření certifikátu v `RUN` (`curl -k` i ve shluku voleb `-fsSLk` a za `sudo`/`env`, `--insecure`, `wget --no-check-certificate`; hodnota jiné volby jako `-okernel.tgz` nebo `-dkey=1` se nepočítá), `EXPOSE 22` (LOW, každý výskyt zvlášť) a chybějící `.dockerignore`.

Každý nález nese pravidlo (`kind`: `dockerignore`, `image-eol`, `image-digest`, `image-unpinned`, `env-secret`, `chmod-777`, `insecure-download`, `pipe-to-shell`, `expose-22`, `add-url`, `root-user`); podle něj se stejné nálezy na kartě repa a v reportu seskupují do jednoho řádku, různá pravidla zůstávají zvlášť.

## Proč to vadí

Plovoucí tagy rozbijí reprodukovatelnost a tag může autor image kdykoli přesunout na jiný obsah, image bez podpory už nedostává bezpečnostní opravy, root v kontejneru zvětšuje dopad průniku, `ENV` s heslem zůstane ve vrstvách image a bez `.dockerignore` se do build contextu dostane `.git` i `.env`. Soubory s právy 777 může přepsat kterýkoli proces v kontejneru, stažení bez ověření certifikátu jde na cestě podvrhnout a SSH server v kontejneru je zbytečný vstup navíc.

## Co udělá léčba

1. Přidá `.dockerignore` s obvyklými položkami (`.git`, `.env`, artefakty).
2. Do finální fáze vloží `USER 65534:65534` (uživatel nobody) před první `CMD`/`ENTRYPOINT` (je-li za ním ještě jiné `USER`, třeba `USER root`, přidá ho na konec souboru, aby platil).

## Co zbývá na tobě

1. Ověř, že aplikace nepotřebuje port pod 1024 ani zápis mimo vlastní adresáře.
2. Tagy, digest a `ADD` z URL uprav ručně – oprava by potřebovala síť.

## Postup

1. Připni verzi image (`python:3.12-slim`) i digest: `FROM python:3.12-slim@sha256:…` (digest zjistíš přes `docker buildx imagetools inspect python:3.12-slim`); aktualizace digestu pak hlídá Dependabot / Renovate. Image bez podpory nahraď podporovanou řadou.
2. Přidej neprivilegovaného uživatele (`RUN useradd -r app` + `USER app`).
3. Tajemství předávej za běhu nebo přes `RUN --mount=type=secret`.
4. `ADD https://…` a `RUN curl … | sh` nahraď stažením do souboru s ověřením kontrolního součtu (`sha256sum -c`); `-k` a `--no-check-certificate` odeber (vlastní certifikační autoritu přidej do image).
5. Místo `chmod 777` nastav vlastníka (`COPY --chown=app`) a jen nutná práva; místo SSH použij `docker exec`.
6. Oprava (`f`, `repo-doctor fix`) přidá `.dockerignore` a do finální fáze `USER 65534:65534` (uživatel nobody) před první `CMD`/`ENTRYPOINT` (je-li za ním ještě jiné `USER`, třeba `USER root`, přidá ho na konec souboru, aby platil). Ověř, že aplikace nepotřebuje port pod 1024 ani zápis mimo vlastní adresáře. Tagy, digest, `ADD` z URL a tajemství zůstávají ruční: oprava by potřebovala síť (digest, kontrolní součet) nebo znalost aplikace.
