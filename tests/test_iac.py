from __future__ import annotations

import time
from pathlib import Path

from repo_doctor.checks.iac import walk
from repo_doctor.models import Finding, Severity
from tests.factory import RepoBuilder, fake_generic_secret, healthy_python_repo
from tests.helpers import run
from tests.timing import cpu_budget

# Manifests, HCL and playbooks are only text for the detector – nothing is deployed or run.

CHECK = "iac-risks"


def _rules(findings: list[Finding]) -> set[str]:
    return {":".join(f.key.split(":")[:2]) for f in findings}


K8S_SAFE = """\
apiVersion: apps/v1
kind: Deployment
metadata: {name: web}
spec:
  template:
    spec:
      securityContext: {runAsNonRoot: true}
      containers:
        - name: web
          image: nginx:1.27
          resources: {limits: {cpu: "1", memory: 256Mi}}
"""

K8S_RISKY = """\
apiVersion: v1
kind: Pod
metadata: {name: debug}
spec:
  hostNetwork: true
  hostPID: true
  volumes:
    - name: root
      hostPath: {path: /}
  containers:
    - name: c
      image: busybox:1
      securityContext: {privileged: true}
---
apiVersion: batch/v1
kind: CronJob
metadata: {name: backup}
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: b
              image: x:1
              securityContext: {runAsUser: 0}
"""


def test_healthy_repo_and_safe_manifest(tmp_path: Path) -> None:
    rb = healthy_python_repo(tmp_path / "ok")
    rb.write("k8s/web.yaml", K8S_SAFE)
    rb.write("config.yml", "apiVersion: 1\nkind: Config\nname: x\n")  # not a Kubernetes object
    rb.write("main.tf", 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n').commit()
    assert run(CHECK, rb.path) == []


def test_kubernetes_by_content_not_path(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("anything/pod.yml", K8S_RISKY).commit()
    findings = run(CHECK, rb.path)
    assert _rules(findings) == {
        "k8s:privileged",
        "k8s:host-network",
        "k8s:host-pid",
        "k8s:host-path",
        "k8s:root",
        "k8s:no-limits",
    }
    root = next(f for f in findings if f.key.startswith("k8s:root"))
    assert root.severity == Severity.LOW and "backup" in root.message and "debug" in root.message
    priv = next(f for f in findings if f.key.startswith("k8s:privileged"))
    assert priv.severity == Severity.MEDIUM


def test_helm_template_is_read_by_lines(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(
        "chart/templates/ds.yaml",
        "apiVersion: apps/v1\nkind: DaemonSet\nmetadata:\n  name: {{ .Release.Name }}\n"
        "spec:\n  template:\n    spec:\n      hostNetwork: true\n"
        "      containers:\n        - securityContext:\n            privileged: true\n",
    )
    rb.write("chart/templates/_helpers.tpl", '{{- define "x" -}}privileged: true{{- end }}\n')
    rb.commit()
    findings = run(CHECK, rb.path)
    assert _rules(findings) == {"k8s:host-network", "k8s:privileged"}
    assert next(f for f in findings if "host-network" in f.key).location.line == 8


TF = """\
# resource "aws_security_group" "old" { ingress { cidr_blocks = ["0.0.0.0/0"] } }
resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group_rule" "in" {
  type        = "ingress"
  cidr_blocks = ["::/0"]
}

resource "aws_security_group_rule" "out" {
  type        = "egress"
  cidr_blocks = ["0.0.0.0/0"]
}

resource "aws_s3_bucket_acl" "pub" {
  acl = "public-read"
}

resource "aws_s3_bucket_public_access_block" "pab" {
  block_public_acls = false
}

resource "google_storage_bucket_iam_member" "all" {
  member = "allUsers"
}

variable "db_password" {
  type    = string
  default = "SECRET"
}

variable "api_token" { default = "SHORT" }

variable "region" {
  default = "eu-central-1"
}

locals {
  doc = <<EOT
ingress { cidr_blocks = ["0.0.0.0/0"] }
EOT
}
"""


def test_terraform_rules(tmp_path: Path) -> None:
    secret = fake_generic_secret()
    token = fake_generic_secret(seed=11)
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("infra/main.tf", TF.replace("SECRET", secret).replace("SHORT", token)).commit()
    findings = {":".join(f.key.split(":")[:2]): f for f in run(CHECK, rb.path)}
    assert set(findings) == {
        "terraform:open-ingress",
        "terraform:public-bucket",
        "terraform:var-secret",
    }
    ingress = findings["terraform:open-ingress"]
    assert ingress.location.line == 7 and ingress.data["count"] == 2
    assert "aws_security_group.web" in ingress.message
    assert "aws_security_group_rule.in" in ingress.message
    assert "out" not in ingress.message
    assert findings["terraform:public-bucket"].data["count"] == 3
    var = findings["terraform:var-secret"]
    assert var.severity == Severity.HIGH and var.data["count"] == 2
    assert secret not in var.message and token not in var.message


ANSIBLE_PLAY = """\
- hosts: db
  vars:
    db_password: SECRET
    app_user: deploy
    vaulted_token: !vault |
      $ANSIBLE_VAULT;1.1;AES256
      3131
  tasks:
    - name: create user
      ansible.builtin.user:
        name: app
        password: "{{ user_password }}"
    - name: hidden
      no_log: true
      community.mysql.mysql_user:
        login_password: "{{ pw }}"
    - block:
        - name: nested
          ansible.builtin.uri:
            url: https://example.invalid
            password: "{{ pw }}"
"""


def test_ansible_plain_secrets_and_no_log(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("site.yml", ANSIBLE_PLAY.replace("SECRET", fake_generic_secret()))
    rb.write("group_vars/all.yml", f"admin_password: {fake_generic_secret(seed=12)}\n")
    rb.write("group_vars/vault.yml", "$ANSIBLE_VAULT;1.1;AES256\n6162\n")
    rb.write("roles/web/defaults/main.yml", "web_port: 80\nweb_password: '{{ vault_pw }}'\n")
    rb.commit()
    findings = {f.key: f for f in run(CHECK, rb.path)}
    assert set(findings) == {
        "ansible:plain-secret:site.yml",
        "ansible:no-log:site.yml",
        "ansible:plain-secret:group_vars/all.yml",
    }
    assert findings["ansible:no-log:site.yml"].data["count"] == 2
    assert findings["ansible:no-log:site.yml"].severity == Severity.LOW


def test_hostile_yaml_stays_fast(tmp_path: Path) -> None:
    levels = ['a0: &a0 ["x","x","x","x","x","x","x","x","x"]']
    for i in range(1, 10):
        refs = ",".join([f"*a{i - 1}"] * 9)
        levels.append(f"a{i}: &a{i} [{refs}]")
    bomb = "\n".join(levels)
    k8s_bomb = (
        "apiVersion: v1\nkind: Pod\nmetadata: {name: *a9}\n"
        "spec: {containers: *a9, volumes: *a9, initContainers: *a9}\n"
    )
    deep = "a: " + "[" * 5000 + "]" * 5000 + "\n"
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("group_vars/all.yml", bomb + "\n")
    rb.write("pod.yaml", bomb + "\n" + k8s_bomb)
    rb.write("deep.yml", deep)
    rb.write("docker-compose.yml", "services: " + "{a: " * 5000 + "}" * 5000 + "\n")
    rb.write("roles/x/tasks/main.yml", bomb + "\nt: *a9\n")
    rb.write("big.tf", ('resource "a" "b" {\n' + '  x = "{{{{"\n' * 5000) * 3)
    rb.commit()
    # CPU time (not wall clock): a busy machine does not fail the test, an unguarded bomb takes orders of magnitude longer
    started = time.process_time()
    run(CHECK, rb.path)
    run("compose-risks", rb.path)
    assert time.process_time() - started < cpu_budget(5)


def test_walk_visits_shared_nodes_once() -> None:
    shared: list[object] = [{"password": "x"}]
    doc = {"a": shared, "b": shared, "c": [shared] * 1000}
    keys = [k for k, _v, _d in walk(doc)]
    assert keys.count("password") == 1


def test_compose_new_rules(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(
        "docker-compose.yml",
        "services:\n"
        "  db:\n    image: postgres\n    environment:\n"
        f"      POSTGRES_PASSWORD: {fake_generic_secret()}\n"
        "      POSTGRES_USER: app\n"
        "  app:\n    image: app:1.0\n    pid: host\n    security_opt: [seccomp:unconfined]\n"
        f"    environment: [API_TOKEN={fake_generic_secret(seed=13)}, 'DB_PASSWORD=${{DB_PW}}']\n"
        "    volumes: ['/:/host:ro']\n"
        "  built:\n    build: .\n    image: mine\n"
        "  env:\n    image: x:${TAG}\n    environment: {SECRET_KEY_FILE: /run/secrets/k}\n",
    ).commit()
    pairs = {(f.key.split(":")[1], f.key.rsplit(":", 1)[1]) for f in run("compose-risks", rb.path)}
    assert pairs == {
        ("image-unpinned", "db"),
        ("env-secret", "db"),
        ("env-secret", "app"),
        ("pid-host", "app"),
        ("seccomp-unconfined", "app"),
        ("host-root", "app"),
    }


def test_docker_hygiene_new_rules(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(".dockerignore", ".git\n")
    rb.write(
        "Dockerfile",
        "FROM python:3.12\n"
        "RUN chmod -R 777 /app\n"
        "RUN curl -fsSLk https://example.invalid/x -o x && echo ok\n"
        "RUN wget --no-check-certificate https://example.invalid/y\n"
        "RUN curl -fsSL https://example.invalid/z -o z && chmod 755 z\n"
        "EXPOSE 8080 22/tcp\n"
        "USER app\n",
    ).commit()
    findings = run("docker-hygiene", rb.path)
    rules = sorted((f.key.split(":")[1], f.location.line) for f in findings)
    assert rules == [
        ("chmod-777", 2),
        ("digest", 1),  # FROM with a tag but no digest (supply chain, #169)
        ("expose-22", 6),
        ("insecure-download", 3),
        ("insecure-download", 4),
    ]
    assert next(f for f in findings if "chmod" in f.key).severity == Severity.LOW


def test_docker_curl_k_by_options_and_repeated_expose(tmp_path: Path) -> None:
    from repo_doctor.checks.docker import _insecure_download

    for command in (
        "curl -okernel.tgz https://example.invalid/k.tgz",
        "curl -dkey=1 https://example.invalid/api",
        "curl -ukevin:x https://example.invalid/",
        "curl -o k https://example.invalid/k",
        "curl -H 'X-k: 1' https://example.invalid/",
        "curl -fsSL https://example.invalid/ -- -k",
    ):
        assert not _insecure_download(command), command
    for command in (
        "sudo curl -k https://example.invalid/",
        "sudo -u root curl -sk https://example.invalid/",
        "env X=1 curl -fsSLk https://example.invalid/",
        "curl -o x -k https://example.invalid/",
    ):
        assert _insecure_download(command), command
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(".dockerignore", ".git\n")
    rb.write(
        "Dockerfile",
        "FROM python:3.12 AS a\nEXPOSE 22\nFROM python:3.12\nEXPOSE 22\nUSER app\n",
    ).commit()
    keys = [f.key for f in run("docker-hygiene", rb.path) if "expose" in f.key]
    assert keys == ["Dockerfile:expose-22", "Dockerfile:expose-22:2"]


def test_ansible_literal_passwords_in_tasks_and_inventories(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(
        "roles/db/tasks/main.yml",
        "- name: literal\n"
        "  ansible.builtin.user:\n"
        "    name: app\n"
        f"    password: {fake_generic_secret()}\n"
        "- name: free form\n"
        f"  mysql_user: name=app password={fake_generic_secret(seed=14)} priv=*.*:ALL\n",
    )
    rb.write(
        "inventory/hosts.yml",
        "all:\n  hosts:\n    web1:\n      ansible_host: 10.0.0.5\n"
        f"      ansible_password: {fake_generic_secret(seed=15)}\n",
    )
    rb.write(
        "hosts.ini",
        "[web]\n"
        f"web1 ansible_host=10.0.0.5 ansible_ssh_pass={fake_generic_secret(seed=16)}\n"
        "web2 ansible_host=10.0.0.6\n",
    )
    rb.commit()
    findings = {f.key: f for f in run(CHECK, rb.path)}
    assert set(findings) == {
        "ansible:plain-secret:roles/db/tasks/main.yml",
        "ansible:no-log:roles/db/tasks/main.yml",
        "ansible:plain-secret:inventory/hosts.yml",
        "ansible:plain-secret:hosts.ini",
    }
    assert findings["ansible:plain-secret:roles/db/tasks/main.yml"].data["count"] == 2
    assert findings["ansible:plain-secret:roles/db/tasks/main.yml"].severity == Severity.MEDIUM


def test_ansible_variables_and_commands_are_not_plain_secrets(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(
        "roles/db/tasks/main.yml",
        "- name: from vault\n"
        "  no_log: true\n"
        "  mysql_user: name=app password={{ vault_db_pw }}\n"
        "- name: shell line\n"
        "  ansible.builtin.shell: PGPASSWORD=$PW psql -c 'select 1'\n",
    )
    rb.write(
        "inventory/hosts.yml",
        "all:\n  hosts:\n    web1:\n      ansible_password: '{{ vault_web1 }}'\n",
    )
    rb.write("hosts", "127.0.0.1 localhost\n")
    rb.write("hosts.ini", "[web]\nweb1 ansible_ssh_pass={{ vault_pw }} ansible_user=deploy\n")
    rb.commit()
    assert run(CHECK, rb.path) == []


def test_key_values_regex_is_linear() -> None:
    from repo_doctor.checks.iac import key_values

    crafted = [
        ' a="' * 20_000,
        " a='" + "b=c " * 20_000,
        "a" * 100_000 + "=",
        " a=" * 30_000,
    ]
    start = time.process_time()
    for text in crafted:
        key_values(text)
    assert time.process_time() - start < cpu_budget(1)
