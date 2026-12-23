"""Files that cannot be parsed must not look clean (#191).

The sample sources are only text for the detector: they are written to a temporary repo and are
never run or imported.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from repo_doctor.models import Finding, Severity
from tests.factory import RepoBuilder
from tests.helpers import run

RISKY = (
    "import pickle, requests, subprocess\n"
    "def f(user, data):\n"
    "    eval(user)\n"
    "    subprocess.run(user, shell=True)\n"
    "    pickle.loads(data)\n"
    "    requests.get(user, verify=False)\n"
)
CONFLICT = "<<<<<<< HEAD\nx = 1\n=======\nx = 2\n>>>>>>> feature\n"


def _by_check(found: list[Finding]) -> dict[str, list[Finding]]:
    out: dict[str, list[Finding]] = {}
    for f in found:
        out.setdefault(f.check_id, []).append(f)
    return out


def test_python_with_conflict_markers_is_scanned_by_fallback(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("app.py", RISKY + CONFLICT).commit()
    found = _by_check(run("python-risks", rb.path))
    rules = {f.key.split(":")[1] for f in found["python-risks"]}
    assert {"eval", "shell", "pickle", "tls-off"} <= rules
    (inc,) = found["scan-incomplete"]
    assert inc.key == "python-risks:unparsable" and "app.py" in inc.message
    assert inc.severity is Severity.MEDIUM and inc.data["files"] == ["app.py"]


def test_parsable_python_has_no_incomplete(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("app.py", RISKY).commit()
    found = _by_check(run("python-risks", rb.path))
    assert "scan-incomplete" not in found and len(found["python-risks"]) >= 4


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("{{cookiecutter.slug}}/main.py", "def f(:\n    pass\n"),
        ("tpl/settings.py", "DEBUG = {{ debug }}\n{% if x %}\nx = 1\n{% endif %}\n"),
    ],
)
def test_templates_are_skipped_silently(tmp_path: Path, path: str, text: str) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(path, text).commit()
    assert run("python-risks", rb.path) == []


def test_python2_gets_fallback_without_noise(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("old.py", 'import os\nprint "hi"\nos.system(cmd)\n').commit()
    found = run("python-risks", rb.path)
    assert [f.key.split(":")[1] for f in found] == ["os-system"]


def test_fallback_ignores_comments_and_literal_eval(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("a.py", '# eval(user), shell=True\neval("1 + 1")\ndef (\n').commit()
    found = _by_check(run("python-risks", rb.path))
    assert "python-risks" not in found and "scan-incomplete" in found


def test_invalid_compose_is_reported(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("compose.yaml", "services:\n  db:\n    image: postgres\n" + CONFLICT).commit()
    (inc,) = run("compose-risks", rb.path)
    assert inc.key == "compose-risks:unparsable" and "compose.yaml" in inc.message
    rb.write("compose.yaml", "services:\n  db:\n    image: postgres:16\n").commit()
    assert run("compose-risks", rb.path) == []


def test_invalid_workflow_is_reported(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write(".github/workflows/ci.yml", "on: push\njobs:\n  t: [\n").commit()
    rb.write(".gitlab-ci.yml", "a: [\n").commit()
    inc = [f for f in run("ci-security", rb.path) if f.check_id == "scan-incomplete"]
    assert len(inc) == 1 and inc[0].key == "ci-security:unparsable"
    assert inc[0].data["files"] == [".github/workflows/ci.yml", ".gitlab-ci.yml"]


def test_invalid_manifest_is_reported_other_yaml_is_not(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("k8s/pod.yaml", "apiVersion: v1\nkind: Pod\nspec: [\n")
    rb.write("notes/random.yaml", "a: [\n")  # other invalid YAML is of no interest to the check
    rb.write("k8s/tpl.yaml", "apiVersion: v1\nkind: Pod\nx: {{ .Values.x }\n")
    rb.commit()
    (inc,) = run("iac-risks", rb.path)
    assert inc.key == "iac-risks:unparsable" and inc.data["files"] == ["k8s/pod.yaml"]


def test_python2_heuristic_is_linear_on_many_blank_lines(tmp_path: Path) -> None:
    import time

    rb = RepoBuilder.create(tmp_path / "r")
    rb.write("big.py", "def (\n" + " \n" * 200_000).commit()
    start = time.monotonic()
    found = run("python-risks", rb.path)
    assert time.monotonic() - start < 5
    assert [f.check_id for f in found] == ["scan-incomplete"]
