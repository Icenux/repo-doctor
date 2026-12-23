from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path

from repo_doctor.models import Finding, Severity
from tests.factory import RepoBuilder, healthy_python_repo
from tests.helpers import run
from tests.timing import cpu_budget

# The sample sources below are just text for the detector: they are written into a temporary repo
# and read as data, never run or imported.
STATIC = ["python-risks", "js-risks", "shell-risks", "compose-risks", "trojan-source", "code-risks"]


def _rules(findings: list[Finding]) -> set[str]:
    return {f.key.split(":")[1] for f in findings}


def test_healthy_repo_has_no_static_findings(tmp_path: Path) -> None:
    rb = healthy_python_repo(tmp_path / "ok")
    for check in STATIC:
        assert run(check, rb.path) == [], check


PY_RISKY = """\
import os, pickle, subprocess, tempfile, yaml, requests

def f(user, data):
    eval(user)
    exec(user)
    subprocess.run(user, shell=True)
    os.system(user)
    pickle.loads(data)
    yaml.load(data)
    requests.get("https://x.invalid", verify=False)
    tempfile.mktemp()
    breakpoint()
    try:
        pass
    except:
        pass

app.run(debug=True)
"""

PY_FINE = """\
import subprocess, yaml, ast

def f(data):
    eval("1 + 1")
    subprocess.run(["ls"], check=True)
    yaml.safe_load(data)
    yaml.load(data, Loader=yaml.SafeLoader)
    ast.literal_eval(data)
    try:
        pass
    except Exception:
        pass
"""


def test_python_risks(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("app/risky.py", PY_RISKY).write("app/fine.py", PY_FINE)
    rb.write("tests/test_risky.py", PY_RISKY).write("app/old.py", "print 'py2'\n")
    rb.write("proj/settings.py", "DEBUG = True\nALLOWED = []\n").commit()
    findings = run("python-risks", rb.path)
    assert {f.location.path for f in findings} == {"app/risky.py", "proj/settings.py"}
    by_rule = {f.key.split(":")[1]: f for f in findings if f.location.path == "app/risky.py"}
    assert set(by_rule) == {
        "eval",
        "shell",
        "os-system",
        "pickle",
        "yaml-load",
        "tls-off",
        "debug-mode",
        "bare-except",
        "debugger",
        "mktemp",
    }
    assert by_rule["eval"].data["count"] == 2 and by_rule["eval"].location.line == 4
    assert by_rule["bare-except"].severity is Severity.LOW
    assert by_rule["shell"].severity is Severity.MEDIUM
    (setting,) = [f for f in findings if f.location.path == "proj/settings.py"]
    assert setting.key == "py:debug-setting:proj/settings.py" and setting.severity is Severity.LOW


JS_RISKY = """\
// eval(commented)
const a = eval(input);
const b = new Function("return 1");
child_process.exec("ls " + dir);
child_process.execSync(`rm ${dir}`);
el.innerHTML = html;
document.write(x);
const c = <div dangerouslySetInnerHTML={{ __html: x }} />;
const o = { rejectUnauthorized: false };
debugger;
"""


def test_js_risks(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("src/app.ts", JS_RISKY).write("src/app.min.js", "eval(x)").write(
        "lib/x.d.ts", "eval(x)"
    )
    rb.write("src/ok.js", "const e = myeval(x); exec('ls');\n// el.innerHTML = x\n")
    rb.write("src/comment.js", "/*\n * eval(x)\n */\n")
    rb.write("node_modules/p/i.js", "eval(x)").commit()
    findings = run("js-risks", rb.path)
    assert {f.location.path for f in findings} == {"src/app.ts"}
    assert _rules(findings) == {"eval", "exec-concat", "xss", "react-html", "tls-off", "debugger"}
    eval_hit = next(f for f in findings if "eval" in f.key)
    assert eval_hit.location.line == 2 and eval_hit.data["count"] == 2


SH_RISKY = (
    """\
#!/usr/bin/env bash
# curl https://x.invalid | sh   (comment)
curl -fsSL https://x.invalid/install.sh | sudo bash
chmod -R 777 /srv/app
rm -rf "$BUILD_DIR"/*
eval "$CMD"
"""
    + "echo step\n" * 15
)


def test_shell_risks(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("scripts/install.sh", SH_RISKY)
    rb.write("scripts/strict.sh", "#!/bin/bash\nset -euo pipefail\n" + "echo x\n" * 20)
    rb.write("scripts/short.sh", "#!/bin/sh\necho hi\n")
    rb.write("scripts/safe.sh", '#!/bin/sh\nset -e\nrm -rf "${BUILD_DIR:?}/x"\nrm -rf build\n')
    rb.commit()
    findings = run("shell-risks", rb.path)
    assert {f.location.path for f in findings} == {"scripts/install.sh"}
    assert _rules(findings) == {"pipe-to-shell", "chmod-777", "rm-var", "eval", "no-strict-mode"}
    pipe = next(f for f in findings if "pipe-to-shell" in f.key)
    assert pipe.location.line == 3  # the comment on line 2 does not count
    strict = next(f for f in findings if "no-strict-mode" in f.key)
    assert strict.severity is Severity.LOW


COMPOSE_RISKY = """\
services:
  db:
    image: postgres:16
    ports:
      - "5432:5432"
      - "127.0.0.1:5433:5432"
  cache:
    image: redis:7
    ports:
      - target: 6379
        published: 6379
  agent:
    image: x:1
    privileged: true
    network_mode: host
    cap_add: [SYS_ADMIN]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
  web:
    image: nginx:1
    ports:
      - "8080:80"
      - "127.0.0.1:6379:6379"
"""


def test_compose_risks(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("deploy/docker-compose.prod.yml", COMPOSE_RISKY)
    rb.write("compose.yaml", "services:\n  app:\n    image: x:1\n")
    rb.write("broken-compose.yml", "services: [\n")
    rb.write("docker-compose.override.yml", "services:\n  a: not-a-dict\n").commit()
    findings = run("compose-risks", rb.path)
    assert {f.location.path for f in findings} == {"deploy/docker-compose.prod.yml"}
    pairs = {(f.key.split(":")[1], f.key.rsplit(":", 1)[1]) for f in findings}
    assert pairs == {
        ("db-exposed", "db"),
        ("db-exposed", "cache"),
        ("privileged", "agent"),
        ("host-network", "agent"),
        ("cap-add", "agent"),
        ("docker-sock", "agent"),
    }
    assert "agent" in next(f for f in findings if "privileged" in f.key).message


def test_too_many_findings_are_reported_as_incomplete(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    for i in range(60):
        rb.write(f"m{i}.py", "try:\n    pass\nexcept:\n    pass\n")
    rb.commit()
    findings = run("python-risks", rb.path)
    assert len(findings) == 51
    assert findings[-1].check_id == "scan-incomplete"


def test_hostile_long_lines_stay_fast(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("a.js", "eval(" * 200_000 + "\n" + ("curl " * 150 + "\n") * 500)
    rb.write("b.sh", "#!/bin/sh\n" + ("curl x " * 140 + "\n") * 900)
    rb.write("c.js", "x" * 900 + " eval(y)\n" + "(" * 900 + "\n")
    rb.commit()
    started = time.process_time()  # CPU: on a busy machine it does not depend on waiting
    for check in ("js-risks", "shell-risks"):
        run(check, rb.path)
    assert time.process_time() - started < cpu_budget(5)
    assert "eval" in _rules(run("js-risks", rb.path))  # a line under the limit is still read


def test_compose_hostile_yaml_does_not_break_or_blow_up(tmp_path: Path) -> None:
    levels = ['a0: &a0 ["x","x","x","x","x","x","x","x","x"]']
    for i in range(1, 10):
        refs = ",".join([f"*a{i - 1}"] * 9)
        levels.append(f"a{i}: &a{i} [{refs}]")
    bomb = "\n".join(levels)
    odd = (
        "services:\n"
        "  s1: {volumes: 5, ports: {a: b}, cap_add: [[1], 2], network_mode: [x]}\n"
        "  s2: {ports: ['²:3', '\u0663\u0662:3', 123456789:80], volumes: [{source: [1]}]}\n"
        "  s3: {volumes: *a9, ports: *a9, cap_add: *a9}\n"
        "  4: {privileged: true}\n"
        "  real: {privileged: true}\n"
    )
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("docker-compose.yml", bomb + "\n" + odd).commit()
    started = time.process_time()  # CPU: on a busy machine it does not depend on waiting
    findings = run("compose-risks", rb.path)
    assert time.process_time() - started < cpu_budget(5)
    assert {f.key.rsplit(":", 1)[1] for f in findings} == {"4", "real"}


PY_NEW_RISKY = """\
import hashlib, random, ssl, tarfile
from jinja2 import Environment
import paramiko

def f(cur, user, password, name):
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    cur.execute("DELETE FROM t WHERE id = %s" % user)
    cur.execute("UPDATE t SET a = " + user)
    cur.execute("SELECT {} FROM t".format(name))
    digest = hashlib.md5(password.encode()).hexdigest()
    reset_token = "".join(random.choice("abc") for _ in range(20))
    tarfile.open(name).extractall("out")
    env = Environment(autoescape=False)
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ctx = ssl._create_unverified_context()
    ssl._create_default_https_context = ssl._create_unverified_context
    app.run(host="0.0.0.0")

SECRET_KEY = "@SECRET@"
"""

PY_NEW_FINE = """\
import hashlib, random, secrets, tarfile, zipfile, os
from jinja2 import Environment

def f(cur, name, data):
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
    cur.execute("SELECT 1")
    cur.execute(f"{name}")
    log.info(f"SELECT {name}")
    etag = hashlib.md5(data).hexdigest()
    delay = random.random()
    reset_token = secrets.token_urlsafe(20)
    tarfile.open(name).extractall("out", filter="data")
    zipfile.ZipFile(name).extractall("out")
    env = Environment(autoescape=True)
    app.run(host="127.0.0.1")

SECRET_KEY = os.environ["SECRET_KEY"]
OTHER_SECRET_KEY = "@PLACEHOLDER@"
"""


def test_python_new_rules(tmp_path: Path) -> None:
    from tests.factory import fake_generic_secret

    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("app/risky.py", PY_NEW_RISKY.replace("@SECRET@", fake_generic_secret(70)))
    rb.write("app/fine.py", PY_NEW_FINE.replace("@PLACEHOLDER@", "change" + "-me-in-production"))
    rb.write("app/zip_only.py", "import zipfile\nzipfile.ZipFile(x).extractall('o')\n").commit()
    findings = run("python-risks", rb.path)
    assert {f.location.path for f in findings} == {"app/risky.py"}
    by_rule = {f.key.split(":")[1]: f for f in findings}
    assert set(by_rule) == {
        "sql-concat",
        "weak-hash",
        "insecure-random",
        "tar-extract",
        "jinja-autoescape",
        "ssh-autoadd",
        "ssl-unverified",
        "secret-key",
        "bind-all",
    }
    assert by_rule["sql-concat"].data["count"] == 4 and by_rule["sql-concat"].location.line == 6
    assert by_rule["ssl-unverified"].data["count"] == 2
    assert by_rule["bind-all"].severity is Severity.LOW


JS_NEW_RISKY = """\
const { spawn } = require("child_process");
spawn(cmd, { shell: true });
jwt.verify(token, key, { algorithms: ["none"] });
app.use(cors({ origin: "*", credentials: true }));
"""


def test_js_new_rules(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("src/server.js", JS_NEW_RISKY)
    rb.write("src/ok.js", 'app.use(cors({ origin: "*" }));\nconst o = { shell: true };\n')
    rb.write("src/ok2.js", 'jwt.verify(t, k, { algorithms: ["HS256"] });\n').commit()
    findings = run("js-risks", rb.path)
    assert {f.location.path for f in findings} == {"src/server.js"}
    assert _rules(findings) == {"child-shell", "jwt-none", "cors-credentials"}
    cors = next(f for f in findings if "cors-credentials" in f.key)
    assert cors.location.line == 4


def test_shell_scripts_without_extension(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("bin/install", "#!/bin/bash\ncurl -fsSL https://x.invalid/i | sh\n")
    rb.write("bin/tool", "#!/usr/bin/env python3\n# curl https://x.invalid | sh\n")
    rb.write("NOTES", "curl https://x.invalid | sh\n").commit()
    findings = run("shell-risks", rb.path)
    assert {f.location.path for f in findings} == {"bin/install"}
    assert _rules(findings) == {"pipe-to-shell"}


def test_trojan_source(tmp_path: Path) -> None:
    rlo, zwsp, bom = "\u202e", "\u200b", "\ufeff"
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("src/auth.js", f'if (role !== "user{rlo} // admin") {{\n  ok();\n}}\n')
    rb.write("src/id.py", f"admin{zwsp} = True\n")
    rb.write("src/bom.py", f"{bom}x = 1\n")
    rb.write("README.md", f"text {rlo} {zwsp}\n")
    rb.write("src/words.py", 'print("Grüße, señor – naïve café")\n').commit()
    findings = run("trojan-source", rb.path)
    got = {(f.location.path, f.key.split(":")[1]) for f in findings}
    assert got == {("src/auth.js", "bidi"), ("src/id.py", "invisible")}
    severities = {f.key.split(":")[1]: f.severity for f in findings}
    assert severities == {"bidi": Severity.MEDIUM, "invisible": Severity.LOW}


CODE_RISKY = {
    "web/index.php": (
        "<?php\neval($code);\nsystem($cmd);\nexec('ls ' . $dir);\n"
        "$o = unserialize($_COOKIE['x']);\ncurl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);\n"
    ),
    "cmd/main.go": (
        "tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}\n"
        'exec.Command("sh", "-c", userCmd)\n'
    ),
    "src/Main.java": (
        'Runtime.getRuntime().exec("ping " + host);\n'
        "HttpClients.custom().setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE);\n"
    ),
    "src/App.kt": 'ProcessBuilder("sh", "-c", cmd)\nhostnameVerifier { _, _ -> true }\n',
    "app/run.rb": (
        'system("tar xf #{params[:file]}")\nout = `ls #{dir}`\neval(params[:code])\n'
        "http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n"
    ),
    "src/Net.cs": (
        "handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;\n"
        'Process.Start("cmd.exe", "/c " + input);\n'
    ),
}
CODE_FINE = {
    "web/ok.php": (
        "<?php\n// eval($x);\n$pdo->exec($sql);\nsystem('ls');\n"
        "exec('ls ' . escapeshellarg($dir));\n$q = \"SELECT * FROM `$table`\";\n"
    ),
    "cmd/ok.go": 'exec.Command("git", "status")\ncfg := &tls.Config{MinVersion: tls.VersionTLS12}\n',
    "src/Ok.java": 'new ProcessBuilder("git", "status");\n',
    "app/ok.rb": 'system("ls", dir)\nputs "`#{name}` done"\n',
    "src/Ok.cs": 'Process.Start("git", "status");\n',
}


def test_code_risks_other_languages(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    for path, text in {**CODE_RISKY, **CODE_FINE}.items():
        rb.write(path, text)
    rb.commit()
    findings = run("code-risks", rb.path)
    assert {f.location.path for f in findings} == set(CODE_RISKY)
    assert _rules(findings) == {
        "php-eval",
        "php-exec",
        "php-unserialize",
        "php-tls-off",
        "go-tls-off",
        "go-shell",
        "java-exec",
        "java-tls-off",
        "rb-exec",
        "rb-eval",
        "rb-tls-off",
        "cs-exec",
        "cs-tls-off",
    }
    php_exec = next(f for f in findings if f.key == "code:php-exec:web/index.php")
    assert php_exec.data["count"] == 2
    rb_exec = next(f for f in findings if f.key == "code:rb-exec:app/run.rb")
    assert rb_exec.data["count"] == 2


def test_new_rules_hostile_lines_stay_fast(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("a.php", ("exec('" + "'" * 900 + "\n") * 300)
    rb.write("b.rb", ('system("' + "#" * 900 + "\n") * 300)
    rb.write("c.cs", ("ServerCertificateValidationCallback = (" + "(" * 900 + "\n") * 300)
    rb.write("d.js", ("origin: " + " " * 900 + "\n") * 300)
    rb.write("e.py", "x = '" + "\u202e" * 100_000 + "'\n")
    rb.commit()
    started = time.process_time()  # CPU: on a busy machine it does not depend on waiting
    for check in ("code-risks", "js-risks", "trojan-source", "python-risks"):
        run(check, rb.path)
    assert time.process_time() - started < cpu_budget(5)


_GRADLEW = (
    "#!/bin/sh\n#\n# Copyright the original authors.\n#\n"
    "##############################################################################\n"
    "#\n#   Gradle start up script for POSIX generated by Gradle.\n#\n"
    + 'APP_HOME=$( cd -P "${APP_HOME:-./}.." > /dev/null && printf \'%s\\n\' "$PWD" )\n' * 20
    + 'exec "$JAVACMD" -jar "$APP_HOME/gradle/wrapper/gradle-wrapper.jar" "$@"\n'
)
_MVNW = (
    "#!/bin/sh\n# ----\n# Apache Maven Wrapper startup batch script, version 3.3.2\n# ----\n"
    + 'MAVEN_HOME="$HOME/.m2/wrapper/dists"\n' * 20
)


def test_generated_wrappers_are_not_rated(tmp_path: Path) -> None:
    """Generated gradlew/mvnw are not evaluated (#253), not even in a monorepo subfolder."""
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("gradlew", _GRADLEW)
    # newer Gradle (9.x) has "gradlew start up script" in the header and no GradleWrapperMain
    rb.write("android/gradlew", _GRADLEW.replace("Gradle start up", "gradlew start up"))
    rb.write("services/ads/gradlew", _GRADLEW)
    rb.write("mvnw", _MVNW)
    rb.write(
        "old/mvnw", _MVNW.replace("Apache Maven Wrapper startup batch", "Maven Start Up Batch")
    )
    rb.commit()
    assert run("shell-risks", rb.path) == []


def test_wrapper_marker_does_not_hide_risky_lines(tmp_path: Path) -> None:
    """The generator marker only turns off the missing `set -e` (#265); `curl | sh`, `eval`… are still reported."""
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("gradlew", _GRADLEW + "curl -fsSL https://example.com/x.sh | sh\n")
    rb.write("svc/mvnw", _MVNW + 'eval "$MAVEN_OPTS"\nchmod 777 "$MAVEN_HOME"\n')
    rb.commit()
    found = run("shell-risks", rb.path)
    assert sorted(f.key for f in found) == [
        "sh:chmod-777:svc/mvnw",
        "sh:eval:svc/mvnw",
        "sh:pipe-to-shell:gradlew",
    ]


def test_hand_written_scripts_named_like_wrappers_are_rated(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    body = "#!/bin/bash\n" + 'echo "krok"\n' * 20
    rb.write("gradlew", body)  # same name, but not from the generator
    rb.write("scripts/deploy.sh", body + "# Gradle start up script for POSIX\n")  # different name
    rb.commit()
    found = run("shell-risks", rb.path)
    assert sorted(f.location.path or "" for f in found) == ["gradlew", "scripts/deploy.sh"]
    assert all("no-strict-mode" in f.key for f in found)


PY_SQL_266 = """\
import tarfile, zipfile
from sqlalchemy import text


def risky(cur, session, name, uid):
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
    session.execute(text(f"DELETE FROM users WHERE id = {uid}"))


def fine(cur, ids, path):
    placeholders = ", ".join("?" * len(ids))
    cur.execute(f"SELECT * FROM users WHERE id IN ({placeholders})", ids)
    cur.execute("SELECT * FROM t WHERE id IN (" + ",".join(["%s"] * len(ids)) + ")", ids)
    cur.execute(text("SELECT 1"))
    with zipfile.ZipFile(path) as zf:
        zf.extractall("out")
    archive = zipfile.ZipFile(path)
    archive.extractall("out")
"""


def test_python_sql_concat_and_zip_extract_266(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("app/db.py", PY_SQL_266).commit()
    findings = run("python-risks", rb.path)
    by_rule = {f.key.split(":")[1]: f for f in findings}
    assert set(by_rule) == {"sql-concat"}
    assert by_rule["sql-concat"].data["count"] == 2
    assert by_rule["sql-concat"].location.line == 6


JS_266_RISKY = """\
jwt.verify(token, key, { algorithms: ["HS256", "none"] });
const { exec } = require("node:child_process");
exec(cmd, { shell: true });
function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Credentials", "true");
}
"""

JS_266_FINE = """\
// child_process is not used here, the option belongs to another library
spawnLike(cmd, { shell: true });
app.use(cors({ origin: "*" }));
async function load(url) {
  return fetch(url, { credentials: true });
}
jwt.verify(token, key, { algorithms: ["HS256", "RS256"] });
"""


def test_js_jwt_cors_and_child_shell_266(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("src/risky.js", JS_266_RISKY)
    rb.write("src/fine.js", JS_266_FINE).commit()
    findings = run("js-risks", rb.path)
    assert {f.location.path for f in findings} == {"src/risky.js"}
    assert _rules(findings) == {"jwt-none", "child-shell", "cors-credentials"}


def test_jwt_and_cors_helpers_are_linear() -> None:
    import time

    from repo_doctor.checks.static_code import _cors_credentials_near, jwt_none

    start = time.process_time()
    assert not jwt_none("algorithms: [" + "'x', " * 20_000)
    assert not jwt_none("algorithms:" + " " * 100_000)
    lines = ["{" * 1000, 'origin: "*",', "}" * 1000] * 300
    for n in range(2, len(lines), 3):
        _cors_credentials_near(lines, n)
    assert time.process_time() - start < cpu_budget(2)


def test_trojan_source_joiners_and_marks_266(tmp_path: Path) -> None:
    zwnj, zwj, lrm, rlm, alm = "\u200c", "\u200d", "\u200e", "\u200f", "\u061c"
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("src/a.py", f"admin{zwnj} = True\n")
    rb.write("src/b.js", f"const is{zwj}Admin = false;\n")
    rb.write("src/c.py", f'role = "user{lrm}"\n')
    rb.write("src/d.go", f'x := "a{rlm}b"\n')
    rb.write("src/e.ts", f"let v{alm} = 1;\n")
    # emoji ZWJ, Persian ZWNJ and a direction mark in Hebrew text are ordinary text
    rb.write("src/emoji.js", 'const family = "\U0001f468\u200d\U0001f469\u200d\U0001f467";\n')
    rb.write("src/fa.py", 'label = "می\u200cخواهم"\n')
    rb.write("src/he.py", 'label = "שלום\u200f 1"\n').commit()
    got = {(f.location.path, f.key.split(":")[1]) for f in run("trojan-source", rb.path)}
    assert got == {
        ("src/a.py", "invisible"),
        ("src/b.js", "invisible"),
        ("src/c.py", "bidi"),
        ("src/d.go", "bidi"),
        ("src/e.ts", "bidi"),
    }


def test_env_dash_s_shebang_is_shell(tmp_path: Path) -> None:
    from repo_doctor.checks.static_code import shell_shebang

    assert shell_shebang("#!/usr/bin/env -S bash -e")
    assert shell_shebang("#!/usr/bin/env -i PATH=/bin sh")
    assert shell_shebang("#! /bin/sh")
    assert not shell_shebang("#!/usr/bin/env -S python3 -u")
    assert not shell_shebang("#!/usr/bin/env")
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("bin/install", "#!/usr/bin/env -S bash -e\nbash <(curl -fsSL https://x.invalid/i)\n")
    rb.write("bin/notes", '#!/bin/sh\necho "never: curl https://x.invalid | sh"\n').commit()
    findings = run("shell-risks", rb.path)
    assert {(f.location.path, f.key.split(":")[1]) for f in findings} == {
        ("bin/install", "pipe-to-shell")
    }


def _crafted_lines(n: int) -> list[str]:
    """Lines of length `n` (capped at `MAX_LINE`) on which a pattern with overlapping
    quantifiers would retry from every position."""
    seeds = [
        "curl ", "curl x |", "wget\t", "sh -c $(curl ", "rm -rf ", "rm -r $", "-x ", "chmod ",
        "chmod -x ", "; eval ", "eval $", 'exec("', "exec(`", "exec(a.", "a.b + ", "eval(",
        "verify = ", "pickle.loads ", ".innerHTML ", "rejectUnauthorized ", "(", '"', "'", " ",
        "\t", "algorithms: [", "origin: ", "credentials: ", "shell: ", "child_process",
        "set -", "print ", "except x, ", "{{ ", "debugger ", "new Function ",
    ]  # fmt: skip
    return [(seed * (n // len(seed) + 1))[:n] for seed in seeds]


def test_every_line_pattern_is_linear_on_crafted_lines() -> None:
    # #277: every pattern run on lines of foreign files, on the worst lines
    # of length MAX_LINE; the slowest today takes ~0.25 ms per line, a quadratic one would cost tens of ms
    from repo_doctor.checks import static_code as sc
    from repo_doctor.checks.ci_platforms import pipe_to_shell

    lines = _crafted_lines(sc.MAX_LINE)
    patterns = [
        *sc._SH_PATTERNS,
        *sc._PY_FALLBACK,
        *sc._JS_PATTERNS,
        ("py2", sc._PY2),
        ("template", sc._TEMPLATE),
        ("cors-any", sc._CORS_ANY),
        ("cors-credentials", sc._CORS_CREDENTIALS),
        ("shell-true", sc._SHELL_TRUE),
        ("child-process", sc._CHILD_PROCESS),
        ("strict", sc._STRICT),
    ]
    checks: list[tuple[str, Callable[[str], object]]] = [(n, p.search) for n, p in patterns]
    checks += [("jwt-none", sc.jwt_none), ("pipe-to-shell", pipe_to_shell)]
    for name, search in checks:
        start = time.process_time()
        for line in lines:
            search(line)
        per_line = (time.process_time() - start) / len(lines)
        assert per_line < 0.02, (name, per_line)
