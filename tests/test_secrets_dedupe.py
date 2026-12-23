"""One secret = one finding: tree × history × Dockerfile (#195)."""

from __future__ import annotations

from pathlib import Path

from repo_doctor.config import AllowEntry, Config, RootConfig
from repo_doctor.forges.urls import SshConfig
from repo_doctor.models import RepoResult
from repo_doctor.scanner import Scanner, ScanOptions
from tests.factory import RepoBuilder, fake_aws_key, fake_github_token
from tests.helpers import NOW


async def _scan(tmp_path: Path, config: Config | None = None) -> RepoResult:
    cfg = config or Config(roots=[RootConfig(path=str(tmp_path / "projects"))])
    result = await Scanner(
        cfg,
        ScanOptions(
            offline=True, now=NOW, only=["secrets-tree", "secrets-history", "docker-hygiene"]
        ),
        ssh_config=SshConfig(),
    ).run()
    (repo,) = result.repos
    return repo


def _repo(tmp_path: Path) -> RepoBuilder:
    rb = RepoBuilder.create(tmp_path / "projects" / "r")
    rb.write("config.py", f'KEY = "{fake_aws_key()}"\n').commit("add key")
    rb.write("README.md", "# r\n").commit("readme")
    # secret only in history (the file is gone)
    rb.write("old.py", f'TOKEN = "{fake_github_token()}"\n').commit("old")
    rb.git("rm", "-q", "old.py")
    rb.commit("rm old")
    return rb


async def test_secret_in_tree_is_not_repeated_from_history(tmp_path: Path) -> None:
    rb = _repo(tmp_path)
    repo = await _scan(tmp_path)
    tree = [f for f in repo.findings if f.check_id == "secrets-tree"]
    history = [f for f in repo.findings if f.check_id == "secrets-history"]
    assert len(tree) == 1
    # history keeps only the secret that is no longer in the tree
    assert [f.location.path for f in history] == ["old.py"]
    first = rb.git("rev-list", "--reverse", "HEAD").split()[0][:7]
    assert str(tree[0].data["in_history_since"]).startswith(first)


async def test_allowlisted_tree_finding_keeps_history_visible(tmp_path: Path) -> None:
    """Fingerprints do not change: allowlisting the tree finding hides only that one, history stays as before."""
    _repo(tmp_path)
    repo = await _scan(tmp_path)
    (tree,) = [f for f in repo.findings if f.check_id == "secrets-tree"]
    cfg = Config(
        roots=[RootConfig(path=str(tmp_path / "projects"))],
        allowlist=[AllowEntry(hash=tree.fingerprint(repo.name), reason="test")],
    )
    again = await _scan(tmp_path, cfg)
    assert not [f for f in again.findings if f.check_id == "secrets-tree"]
    history = {f.location.path for f in again.findings if f.check_id == "secrets-history"}
    assert history == {"config.py", "old.py"}
    assert again.allowlisted == 1


async def test_dockerfile_env_secret_counts_once(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "projects" / "r")
    rb.write(
        "Dockerfile",
        f"FROM python:3.12@sha256:{'a' * 64}\nENV API_KEY={fake_aws_key()}\nUSER app\n",
    )
    rb.commit("docker")
    repo = await _scan(tmp_path)
    on_line = [f for f in repo.findings if f.location.path == "Dockerfile" and f.location.line == 2]
    assert [f.check_id for f in on_line] == ["secrets-tree"]
    also = on_line[0].data["also_reported_by"]
    assert isinstance(also, list) and also[0].startswith("docker-hygiene: ENV API_KEY")


async def test_other_issue_on_the_same_line_stays_separate(tmp_path: Path) -> None:
    rb = RepoBuilder.create(tmp_path / "projects" / "r")
    rb.write(
        "Dockerfile",
        f"FROM python:3.12@sha256:{'a' * 64}\n"
        f'RUN curl -k -H "Authorization: token {fake_github_token()}" https://example.com/x\n'
        "USER app\n",
    )
    rb.commit("docker")
    repo = await _scan(tmp_path)
    on_line = {f.check_id for f in repo.findings if f.location.line == 2}
    assert on_line == {"secrets-tree", "docker-hygiene"}  # curl -k is a different problem
