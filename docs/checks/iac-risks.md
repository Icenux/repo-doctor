# iac-risks – Risky infrastructure settings (Kubernetes, Terraform, Ansible)

**Category:** Security · **Severity:** MED (secrets in Terraform HIGH, others per rule) · **Automatic fix:** no

## What the check looks for

**Kubernetes and Helm.** A manifest is recognised by its content (`apiVersion` and `kind`), not by its path. For pods and the objects that create them (`Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`, `Job`, `CronJob`, `List`), it reports: `privileged: true`, a `hostPath` volume, `hostNetwork: true`, `hostPID` / `hostIPC: true` (MED), a container that may run as root – no `runAsNonRoot: true` or `runAsUser` > 0 on either the container or the pod (LOW), and a container without `resources.limits` (LOW). Helm templates (`templates/` with `{{ }}`) are not valid YAML, so they are read line by line and only `privileged`, `hostNetwork`, `hostPID`/`hostIPC` and `hostPath` are looked for.

**Terraform** (`*.tf`, read line by line, without an HCL parser): ingress rules with `0.0.0.0/0` or `::/0` (an `ingress` block in `aws_security_group`, `aws_security_group_rule` with `type = "ingress"`, `aws_vpc_security_group_ingress_rule`, `google_compute_firewall`, `azurerm_network_security_rule` with source `*`), public buckets (`acl = "public-read"`, a disabled public access block, `allUsers` / `allAuthenticatedUsers`) (MED) and a secret in the default value of a variable whose name sounds like a password or token (HIGH; the value is not shown in the message). Comments and heredocs are skipped.

**Ansible** (playbooks, `tasks/`, `handlers/`, `group_vars/`, `host_vars/`, `defaults/` and `vars/` in roles, `hosts`/`inventory` inventories and files in an `inventory/` folder, in YAML and INI): passwords and tokens in plain text outside ansible-vault – in variables, in task arguments (also in the free-form `mysql_user: name=app password=…`; not for `shell`/`command`, that is a command line) and in the inventory (`ansible_password:`, `ansible_ssh_pass=…` in `hosts.ini`) (MED; `!vault` values, `{{ ... }}` and fully encrypted files are not reported) and tasks with a `password`, `*_password`, `secret` or `token` parameter without `no_log: true` (LOW).

The files are only read; nothing is deployed. YAML is read with `yaml.safe_load_all` (custom tags are not constructed), traversal is limited in nodes and depth, and deeply nested files are skipped, so malicious YAML cannot overwhelm the scan. CI workflows (`.github/` etc.) are covered by `ci-security`, Compose by `compose-risks` and Dockerfiles by `docker-hygiene`.

A Kubernetes manifest (by `apiVersion` and `kind`) or an Ansible file that is not valid YAML is reported as `scan-incomplete`. Other invalid YAML files and templates with `{{ … }}` are not reported, the check does not look at them.

Each finding carries its rule (`kind`, the same name as in the finding key, e.g. `privileged`); identical findings are grouped into one row on the repo card and in the report by it, different rules stay apart.

## Why it matters

A privileged pod, `hostPath` or `hostNetwork` give the container access to the cluster node; whoever breaks the application controls the node and often the whole cluster. A container without limits can exhaust the node's memory. A security group open to `0.0.0.0/0` exposes the service (often SSH or a database) to the whole internet, and a public bucket is a common source of data leaks. A variable default with a password lies in the repository and in the Terraform state. A password in Ansible variables is in plain text in git, and a task without `no_log` prints it to the CI log.

## Steps

1. Kubernetes: remove `privileged`, `hostPath`, `hostNetwork` and `hostPID` where they are not essential; set `securityContext: {runAsNonRoot: true}` and `resources.limits`.
2. Terraform: limit ingress to specific address ranges (VPN, load balancer); keep buckets private and share through signed URLs or a CDN; secret variables without `default`, with `sensitive = true`, the value passed through `TF_VAR_...` or a secrets manager.
3. Ansible: encrypt passwords (`ansible-vault encrypt_string`) and add `no_log: true` to tasks that handle a password.
4. If a setting is intentional (e.g. a monitoring DaemonSet with `hostPath`), suppress the finding with the allowlist.
