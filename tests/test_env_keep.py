"""A file the env-committed fix stops tracking stays on disk after the merge (#198)."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from repo_doctor import publish, sync
from repo_doctor.config import Config
from repo_doctor.fixes import apply, plan
from repo_doctor.gitwrap import Git
from tests.factory import RepoBuilder, git, with_remote
from tests.helpers import ctx
from tests.test_fixes import _findings

ENV = "DB_PASSWORD=local-password\n"
TODAY = date(2026, 12, 15)


def _heal_env(rb: RepoBuilder) -> str:
    """env-committed treatment → fix branch; returns its name."""
    patches = [p for p in plan(ctx(rb.path), _findings(rb.path)) if p.check_id == "env-committed"]
    assert patches, "env-committed should offer a fix"
    result = apply(Git(rb.path), patches, today=TODAY)
    assert result.branch
    return result.branch


def _repo_with_env(rb: RepoBuilder) -> None:
    rb.write(".env", ENV).write("main.py", "print(1)\n").commit("add env")


def test_local_merge_keeps_untracked_env_on_disk(tmp_path: Path) -> None:
    rb, _bare = with_remote(tmp_path)
    _repo_with_env(rb)
    branch = _heal_env(rb)
    p = publish.plan_merge_local(Git(rb.path), Config(), branch)
    assert p.checked_out and p.kept == [".env"]
    done = publish.apply_merge_local(Git(rb.path), Config(), p)
    assert done.restored == [".env"]
    env = rb.path / ".env"
    assert env.read_text() == ENV
    assert env.stat().st_mode & 0o077 == 0  # owner only
    # no longer tracked and ignored → clean working tree
    assert git(rb.path, "ls-files", ".env") == ""
    assert git(rb.path, "status", "--porcelain") == ""


def test_sync_after_hosting_merge_keeps_env(tmp_path: Path) -> None:
    rb, _bare = with_remote(tmp_path)
    _repo_with_env(rb)
    git(rb.path, "push", "-q", "origin", "main")
    branch = _heal_env(rb)
    # "merge on the hosting": the fix branch reaches origin/main another way
    git(rb.path, "push", "-q", "origin", f"{branch}:main")
    git(rb.path, "fetch", "-q", "origin")
    st = sync.status(rb.path)
    assert st.can_fast_forward and st.kept == [".env"]
    result = sync.fast_forward([rb.path])
    assert result.restored == [(rb.path, [".env"])]
    assert (rb.path / ".env").read_text() == ENV
    assert git(rb.path, "status", "--porcelain") == ""


def test_plain_deletion_is_not_restored(tmp_path: Path) -> None:
    """A file upstream merely deleted (and does not ignore) is not restored."""
    rb, bare = with_remote(tmp_path)
    rb.write("stary.txt", "x\n").commit("add")
    git(rb.path, "push", "-q", "origin", "main")
    other = tmp_path / "elsewhere"
    git(tmp_path, "clone", "-q", str(bare), str(other))
    git(other, "-c", "user.name=User", "-c", "user.email=user@user.abc", "rm", "-q", "stary.txt")
    git(other, "-c", "user.name=User", "-c", "user.email=user@user.abc", "commit", "-qm", "rm")
    git(other, "push", "-q", "origin", "main")
    git(rb.path, "fetch", "-q", "origin")
    st = sync.status(rb.path)
    assert st.can_fast_forward and st.kept == []
    result = sync.fast_forward([rb.path])
    assert result.restored == [] and not (rb.path / "stary.txt").exists()


def test_restore_never_overwrites_existing_file(tmp_path: Path) -> None:
    rb, _bare = with_remote(tmp_path)
    _repo_with_env(rb)
    old = Git(rb.path).rev_parse("HEAD")
    assert old
    (rb.path / ".env").write_text("NEW=1\n")
    assert sync.restore_files(Git(rb.path), old, [".env"]) == []
    assert (rb.path / ".env").read_text() == "NEW=1\n"


def test_fix_text_tells_what_happens_after_merge(tmp_path: Path) -> None:
    rb, _bare = with_remote(tmp_path)
    _repo_with_env(rb)
    (patch,) = [p for p in plan(ctx(rb.path), _findings(rb.path)) if p.check_id == "env-committed"]
    assert "the files stay in the working tree" in patch.summary
    assert "git show" in patch.details and ":.env > .env" in patch.details
    assert patch.details in patch.commit_message  # it also ends up in the PR description
    assert any("Sync" in n for n in patch.notes)


def test_restore_does_not_follow_symlinked_dir(tmp_path: Path) -> None:
    rb, _bare = with_remote(tmp_path)
    rb.write("conf/.env", ENV).commit("add")
    old = Git(rb.path).rev_parse("HEAD")
    assert old
    git(rb.path, "rm", "-rq", "--cached", "conf")
    import shutil

    shutil.rmtree(rb.path / "conf")
    outside = tmp_path / "mimo"
    outside.mkdir()
    (rb.path / "conf").symlink_to(outside)
    assert sync.restore_files(Git(rb.path), old, ["conf/.env"]) == []
    assert not (outside / ".env").exists()


def test_restore_command_is_shell_quoted(tmp_path: Path) -> None:
    rb, _bare = with_remote(tmp_path)
    rb.write(".env.a;touch x", ENV).write("main.py", "print(1)\n").commit("add env")
    (patch,) = [p for p in plan(ctx(rb.path), _findings(rb.path)) if p.check_id == "env-committed"]
    assert "> '.env.a;touch x'" in patch.details
