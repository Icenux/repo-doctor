"""Words that depend on a number (1 repo, 2 repos)."""

from __future__ import annotations


def plural(n: int, one: str, many: str) -> str:
    """`one` for exactly 1, otherwise `many` (including 0)."""
    return one if n == 1 else many


def count(n: int, one: str, many: str) -> str:
    """`5 repos`, `1 item`…"""
    return f"{n} {plural(n, one, many)}"


def items(n: int) -> str:
    return count(n, "item", "items")


def repos(n: int) -> str:
    return count(n, "repo", "repos")


def repositories(n: int) -> str:
    """Longer form than `repos`, for report headers."""
    return count(n, "repository", "repositories")


def commits(n: int) -> str:
    return count(n, "commit", "commits")


def checks(n: int) -> str:
    return count(n, "check", "checks")


def files(n: int) -> str:
    return count(n, "file", "files")


def places(n: int) -> str:
    """`1 place`, `5 places`: a group of identical findings (#255)."""
    return count(n, "place", "places")


def more(n: int) -> str:
    """`… and 1 more`, `… and 5 more`."""
    return f"… and {n} more"
