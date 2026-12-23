"""Checks. Every module in this package is loaded automatically; a new check = a new file
with a class derived from `Check` and the `@register` decorator."""

from repo_doctor.checks.base import (
    REGISTRY,
    Check,
    RepoContext,
    SkipCheck,
    all_checks,
    check_ids,
    get_check,
    register,
    select_checks,
)

__all__ = [
    "REGISTRY",
    "Check",
    "RepoContext",
    "SkipCheck",
    "all_checks",
    "check_ids",
    "get_check",
    "register",
    "select_checks",
]
