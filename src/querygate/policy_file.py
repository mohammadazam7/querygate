"""Policies kept in a file, one per role.

A policy written in code is fine for one agent. Several agents with different access
need the rules somewhere a reviewer can read and a pull request can change. This module
reads them from TOML, which Python parses without a dependency:

.. code-block:: toml

    dialect = "postgres"
    max_rows = 500
    deny_columns = ["ssn"]

    [roles.analyst]
    allow = ["marts.*"]

    [roles.support]
    allow = ["marts.orders", "marts.customers"]
    deny_columns = ["customers.email"]
    max_rows = 50

Top-level keys are defaults. A role must name its own ``allow`` list: there is no
default set of tables, so a role cannot read anything by omission. A role's
``deny_columns`` are added to the top-level ones and can never remove one, so a
column denied for everyone stays denied whatever a role says. ``max_rows`` and
``dialect`` in a role replace the default.

Anything the file says that this module does not understand is an error, not a
warning. A misspelt ``deny_colums`` that was silently ignored would be a policy that
looks stricter than it is.
"""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

from querygate.gate import Policy

_DEFAULT_KEYS = {"dialect", "max_rows", "deny_columns", "roles"}
_ROLE_KEYS = {"allow", "deny_columns", "max_rows", "dialect"}


class PolicyFileError(ValueError):
    """The file is not a policy this module can stand behind."""


def _strings(value: Any, where: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise PolicyFileError(f"{where} must be a list of non-empty strings")
    return list(value)


def _rows(value: Any, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise PolicyFileError(f"{where} must be a positive whole number")
    return value


def _dialect(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PolicyFileError(f"{where} must be the name of a SQL dialect")
    return value


def parse(text: str) -> dict[str, Policy]:
    """Every role in a policy document, by name."""
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as err:
        raise PolicyFileError(f"not valid TOML: {err}") from None
    unknown = sorted(set(document) - _DEFAULT_KEYS)
    if unknown:
        raise PolicyFileError(f"unknown key at the top level: {', '.join(unknown)}")
    dialect = _dialect(document.get("dialect", "duckdb"), "dialect")
    max_rows = _rows(document.get("max_rows", 1000), "max_rows")
    denied = _strings(document.get("deny_columns", []), "deny_columns")
    roles = document.get("roles")
    if not isinstance(roles, dict) or not roles:
        raise PolicyFileError("the file defines no roles; add a [roles.<name>] table")

    policies: dict[str, Policy] = {}
    for name, role in roles.items():
        where = f"roles.{name}"
        if not isinstance(role, dict):
            raise PolicyFileError(f"{where} must be a table")
        unknown = sorted(set(role) - _ROLE_KEYS)
        if unknown:
            raise PolicyFileError(f"unknown key in {where}: {', '.join(unknown)}")
        if "allow" not in role:
            raise PolicyFileError(f"{where} has no allow list; a role must name its tables")
        allow = _strings(role["allow"], f"{where}.allow")
        if not allow:
            raise PolicyFileError(f"{where}.allow is empty; a role must name its tables")
        policies[name] = Policy.of(
            allow,
            deny_columns=[
                *denied,
                *_strings(role.get("deny_columns", []), f"{where}.deny_columns"),
            ],
            max_rows=_rows(role.get("max_rows", max_rows), f"{where}.max_rows"),
            dialect=_dialect(role.get("dialect", dialect), f"{where}.dialect"),
        )
    return policies


def load(path: Path | str) -> dict[str, Policy]:
    """Every role in the policy file at ``path``."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as err:
        raise PolicyFileError(f"cannot read {path}: {err.strerror or err}") from None
    return parse(text)


def for_role(path: Path | str, role: str) -> Policy:
    """The policy of one role. An unknown role is an error that lists the known ones;
    it never falls back to another role's access."""
    policies = load(path)
    if role not in policies:
        raise PolicyFileError(
            f"no role {role!r} in {path}; it defines {', '.join(sorted(policies))}"
        )
    return policies[role]


def describe(policies: dict[str, Policy]) -> str:
    """Who can read what, as a Markdown table with one row per role.

    A policy file is reviewed by reading it, and the effective access of a role is the
    file's defaults combined with the role's own keys. This writes out that combination,
    so a reviewer sees what each role ends up with and a change to a shared default shows
    up in every row it touches. Roles and patterns are sorted, so the output for the
    same policies is always the same text and can be committed and diffed.
    """
    if not policies:
        raise PolicyFileError("there are no roles to describe")
    lines = [
        "| Role | May read | Never returns | Row limit | Dialect |",
        "|---|---|---|---|---|",
    ]
    for name in sorted(policies):
        policy = policies[name]
        tables = ", ".join(f"`{pattern}`" for pattern in sorted(policy.allow))
        denied = ", ".join(f"`{column}`" for column in sorted(policy.deny_columns)) or "nothing"
        lines.append(f"| {name} | {tables} | {denied} | {policy.max_rows:,} | {policy.dialect} |")
    return "\n".join(lines) + "\n"
