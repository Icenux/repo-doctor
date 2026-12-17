# iac-risks – Rizikové nastavení infrastruktury (Kubernetes, Terraform, Ansible)

**Kategorie:** Bezpečnost · **Severity:** MED (tajemství v Terraformu HIGH, ostatní podle pravidla) · **Automatická oprava:** ne

## Co kontrola hledá

**Kubernetes a Helm.** Manifest se pozná podle obsahu (`apiVersion` a `kind`), ne podle cesty. U podů a objektů, které je vytvářejí (`Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`, `Job`, `CronJob`, `List`), hlásí: `privileged: true`, svazek `hostPath`, `hostNetwork: true`, `hostPID` / `hostIPC: true` (MED), kontejner, který může běžet pod rootem – chybí `runAsNonRoot: true` nebo `runAsUser` > 0 u kontejneru ani u podu (LOW), a kontejner bez `resources.limits` (LOW). Helm šablony (`templates/` s `{{ }}`) nejsou platný YAML, proto se čtou po řádcích a hledá se jen `privileged`, `hostNetwork`, `hostPID`/`hostIPC` a `hostPath`.

**Terraform** (`*.tf`, čte se po řádcích, bez parseru HCL): vstupní pravidla s `0.0.0.0/0` nebo `::/0` (blok `ingress` v `aws_security_group`, `aws_security_group_rule` s `type = "ingress"`, `aws_vpc_security_group_ingress_rule`, `google_compute_firewall`, `azurerm_network_security_rule` se zdrojem `*`), veřejné buckety (`acl = "public-read"`, vypnutý public access block, `allUsers` / `allAuthenticatedUsers`) (MED) a tajemství ve výchozí hodnotě proměnné, jejíž název zní jako heslo nebo token (HIGH; hodnota se ve zprávě neukazuje). Komentáře a heredoc se přeskakují.

**Ansible** (playbooky, `tasks/`, `handlers/`, `group_vars/`, `host_vars/`, `defaults/` a `vars/` v rolích, inventáře `hosts`/`inventory` a soubory ve složce `inventory/` v YAML i INI): hesla a tokeny v čistém textu mimo ansible-vault – v proměnných, v argumentech úloh (i ve volném zápisu `mysql_user: name=app password=…`; u `shell`/`command` ne, to je příkazová řádka) a v inventáři (`ansible_password:`, `ansible_ssh_pass=…` v `hosts.ini`) (MED; hodnoty `!vault`, `{{ … }}` a soubory zašifrované celé se nehlásí) a úlohy s parametrem `password`, `*_password`, `secret` nebo `token` bez `no_log: true` (LOW).

Soubory se jen čtou, nic se nenasazuje. YAML se čte přes `yaml.safe_load_all` (vlastní tagy se nevytvářejí), procházení má limit uzlů i hloubky a hluboce vnořené soubory se přeskočí, takže zlomyslný YAML sken nezahltí. Workflow CI (`.github/` apod.) řeší kontrola `ci-security`, Compose `compose-risks` a Dockerfile `docker-hygiene`.

Manifest Kubernetes (podle `apiVersion` a `kind`) nebo soubor Ansible, který není platný YAML, se ohlásí jako `scan-incomplete`. Jiné neplatné YAML soubory a šablony s `{{ … }}` se nehlásí, kontrola je nezkoumá.

Každý nález nese pravidlo (`kind`, stejný název jako v klíči nálezu, např. `privileged`); podle něj se stejné nálezy na kartě repa a v reportu seskupují do jednoho řádku, různá pravidla zůstávají zvlášť.

## Proč to vadí

Privilegovaný pod, `hostPath` nebo `hostNetwork` dávají kontejneru přístup k uzlu clusteru; kdo prolomí aplikaci, ovládne uzel a často celý cluster. Kontejner bez limitů může vyčerpat paměť uzlu. Bezpečnostní skupina otevřená na `0.0.0.0/0` vystaví službu (často SSH nebo databázi) celému internetu a veřejný bucket je častý zdroj úniku dat. Výchozí hodnota proměnné s heslem leží v repu i ve stavu Terraformu. Heslo v proměnných Ansiblu je v čistém textu v gitu a úloha bez `no_log` ho vypíše do logu CI.

## Postup

1. Kubernetes: odeber `privileged`, `hostPath`, `hostNetwork` a `hostPID`, kde nejsou nezbytné; nastav `securityContext: {runAsNonRoot: true}` a `resources.limits`.
2. Terraform: vstup omez na konkrétní rozsahy adres (VPN, load balancer); bucket nech soukromý a sdílej přes podepsané URL nebo CDN; proměnné s tajemstvím bez `default`, s `sensitive = true`, hodnotu předávej přes `TF_VAR_…` nebo správce tajemství.
3. Ansible: hesla zašifruj (`ansible-vault encrypt_string`) a k úlohám s heslem přidej `no_log: true`.
4. Je-li nastavení záměrné (např. DaemonSet pro monitoring s `hostPath`), nález potlač přes allowlist.
