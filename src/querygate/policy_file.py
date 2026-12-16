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

``row_filters`` maps a schema-qualified table to a condition every read of it must
meet. A role's filters are added to the top-level ones; when both name the same table
the role's condition is joined to the default with AND, so a role can narrow a shared
filter but never lift it:

.. code-block:: toml

    [row_filters]
    "marts.cases" = "deleted = false"

    [roles.east_support]
    allow = ["marts.*"]
    row_filters = { "marts.cases" = "region = 'east'" }

Anything the file says that this module does not understand is an error, not a
warning. A misspelt ``deny_colums`` that was silently ignored would be a policy that
looks stricter than it is.
"""

from __future__ import annotations

import csv
import io
import tomllib
from pathlib import Path
from typing import Any

from querygate.gate import Policy

_DEFAULT_KEYS = {"dialect", "max_rows", "deny_columns", "row_filters", "roles"}
_ROLE_KEYS = {"allow", "deny_columns", "max_rows", "dialect", "row_filters"}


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


def _filters(value: Any, where: str) -> dict[str, str]:
    if not isinstance(value, dict) or not all(
        isinstance(k, str) and isinstance(v, str) and v.strip() for k, v in value.items()
    ):
        raise PolicyFileError(f"{where} must map table names to non-empty conditions")
    return {k.lower(): v for k, v in value.items()}


def _merge_filters(default: dict[str, str], role: dict[str, str]) -> dict[str, str]:
    merged = dict(default)
    for table, condition in role.items():
        merged[table] = f"({merged[table]}) AND ({condition})" if table in merged else condition
    return merged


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
    filters = _filters(document.get("row_filters", {}), "row_filters")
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
        role_filters = _filters(role.get("row_filters", {}), f"{where}.row_filters")
        try:
            policies[name] = Policy.of(
                allow,
                deny_columns=[
                    *denied,
                    *_strings(role.get("deny_columns", []), f"{where}.deny_columns"),
                ],
                max_rows=_rows(role.get("max_rows", max_rows), f"{where}.max_rows"),
                dialect=_dialect(role.get("dialect", dialect), f"{where}.dialect"),
                row_filters=_merge_filters(filters, role_filters),
            )
        except ValueError as err:
            if isinstance(err, PolicyFileError):
                raise
            raise PolicyFileError(f"{where}: {err}") from None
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
    filtered = [n for n in sorted(policies) if policies[n].row_filters]
    if filtered:
        lines += ["", "| Role | Table | Rows must match |", "|---|---|---|"]
        for name in filtered:
            for table, condition in sorted(policies[name].row_filters.items()):
                lines.append(f"| {name} | `{table}` | `{condition}` |")
    return "\n".join(lines) + "\n"


def changes(before: dict[str, Policy], after: dict[str, Policy]) -> list[str]:
    """What a change to a policy file does to each role, one line per difference.

    Every line starts with ``wider`` or ``narrower``, so a reviewer sees at once which
    edits give access and which take it away, including edits to a shared default that
    never mention the role. Lines are sorted by role, with ``wider`` first within a role,
    and an unchanged file gives an empty list. A changed dialect is reported as ``changed``:
    it alters how queries are read, not how much can be read.
    """
    lines: list[str] = []
    for name in sorted({*before, *after}):
        old, new = before.get(name), after.get(name)
        if old is None and new is not None:
            lines.append(f"wider: role {name} is new and may read {_listed(new.allow)}")
            continue
        if new is None or old is None:
            lines.append(f"narrower: role {name} is removed")
            continue
        wider: list[str] = []
        narrower: list[str] = []
        if new.allow - old.allow:
            wider.append(f"{name} may now read {_listed(new.allow - old.allow)}")
        if old.allow - new.allow:
            narrower.append(f"{name} may no longer read {_listed(old.allow - new.allow)}")
        if old.deny_columns - new.deny_columns:
            wider.append(
                f"{name} may now be returned {_listed(old.deny_columns - new.deny_columns)}"
            )
        if new.deny_columns - old.deny_columns:
            narrower.append(
                f"{name} is no longer returned {_listed(new.deny_columns - old.deny_columns)}"
            )
        if new.max_rows != old.max_rows:
            target = wider if new.max_rows > old.max_rows else narrower
            target.append(f"{name} row limit {old.max_rows:,} to {new.max_rows:,}")
        old_f, new_f = dict(old.row_filters), dict(new.row_filters)
        for table in sorted(old_f.keys() - new_f.keys()):
            wider.append(f"{name} rows of {table} are no longer filtered")
        for table in sorted(new_f.keys() - old_f.keys()):
            narrower.append(f"{name} rows of {table} must now match {new_f[table]}")
        lines += [f"wider: {line}" for line in wider] + [f"narrower: {line}" for line in narrower]
        for table in sorted(old_f.keys() & new_f.keys()):
            if old_f[table] != new_f[table]:
                lines.append(
                    f"changed: {name} row filter on {table} {old_f[table]} to {new_f[table]}"
                )
        if new.dialect != old.dialect:
            lines.append(f"changed: {name} dialect {old.dialect} to {new.dialect}")
    return lines


def _listed(values: frozenset[str]) -> str:
    return ", ".join(sorted(values))


def who_can_run(sql: str, policies: dict[str, Policy]) -> dict[str, str]:
    """For each role, whether ``sql`` would be allowed and, if not, why.

    The answer for a role is ``"allowed"`` or the reason the gate gives when it refuses.
    This answers the reviewer's other question: not what a role may do, but which roles
    a particular query, a saved report or a dashboard tile, would work for.
    """
    from querygate.gate import Refused, check

    answers: dict[str, str] = {}
    for name in sorted(policies):
        try:
            check(sql, policies[name])
        except Refused as refused:
            answers[name] = f"refused ({refused.rule.value}): {refused}"
        else:
            answers[name] = "allowed"
    return answers


def access_matrix(queries: dict[str, str], policies: dict[str, Policy]) -> str:
    """Which roles each saved query works for, as a Markdown table.

    ``queries`` maps a name (a report, a dashboard tile) to its SQL. Each row is a query
    and each column a role; a cell is ``yes`` or the rule that refuses it, such as
    ``no (column)``. A reviewer checking a policy change can run this over every saved
    query before and after the edit and diff the two tables: a report that stops
    working for a role shows up as one changed cell.
    """
    if not policies:
        raise PolicyFileError("there are no roles to check against")
    if not queries:
        raise PolicyFileError("there are no queries to check")
    roles = sorted(policies)
    lines = [
        "| Query | " + " | ".join(roles) + " |",
        "|---" * (len(roles) + 1) + "|",
    ]
    for name in sorted(queries):
        answers = who_can_run(queries[name], policies)
        cells = []
        for role in roles:
            answer = answers[role]
            cells.append(
                "yes" if answer == "allowed" else "no " + answer[len("refused ") :].split(":")[0]
            )
        lines.append(f"| {name} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def access_csv(queries: dict[str, str], policies: dict[str, Policy]) -> str:
    """The access matrix as CSV, for a spreadsheet or a data catalogue.

    One row per query and role, with the columns ``query``, ``role``, ``allowed``
    (``true`` or ``false``) and ``reason`` (empty when allowed, otherwise the rule and
    message from ``who_can_run``). Long form keeps it easy to filter and pivot.
    """
    if not policies:
        raise PolicyFileError("there are no roles to check against")
    if not queries:
        raise PolicyFileError("there are no queries to check")
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["query", "role", "allowed", "reason"])
    for name in sorted(queries):
        answers = who_can_run(queries[name], policies)
        for role in sorted(policies):
            answer = answers[role]
            allowed = answer == "allowed"
            writer.writerow([name, role, "true" if allowed else "false", "" if allowed else answer])
    return out.getvalue()


def access_changes(
    queries: dict[str, str], before: dict[str, Policy], after: dict[str, Policy]
) -> list[str]:
    """What a policy edit changes for each saved query and role, one line per change.

    The same check as ``access_matrix``, run on the policies before and after the edit,
    reporting only the cells that differ: a role that loses a query it could run, a role
    that gains one, and roles added or removed. An empty list means the edit changes
    nothing for these queries.
    """
    if not queries:
        raise PolicyFileError("there are no queries to check")
    changes = []
    for name in sorted(queries):
        old = who_can_run(queries[name], before) if before else {}
        new = who_can_run(queries[name], after) if after else {}
        for role in sorted(old.keys() | new.keys()):
            was, now = old.get(role, "no such role"), new.get(role, "no such role")
            if was == now:
                continue
            if now == "allowed":
                changes.append(f"{name}: {role} can now run it")
            elif was == "allowed":
                changes.append(f"{name}: {role} loses it, {now}")
            elif (was == "no such role") != (now == "no such role"):
                changes.append(
                    f"{name}: {role} {now if now == 'no such role' else 'added, ' + now}"
                )
    return changes


def load_queries(folder: Path | str) -> dict[str, str]:
    """Saved queries from a folder of ``.sql`` files, by file name without the suffix.

    This is the usual shape of a dashboard's or a report repository's queries, and the
    input ``access_matrix`` and ``access_changes`` expect. Sub-folders are read too and
    the name keeps the path below ``folder`` (``finance/margin``), so two files with the
    same name in different folders stay apart. Empty files are refused, since an empty
    query would be checked as allowed.
    """
    root = Path(folder)
    if not root.is_dir():
        raise PolicyFileError(f"{root} is not a folder")
    queries = {}
    for path in sorted(root.rglob("*.sql")):
        text = path.read_text(encoding="utf-8").strip()
        name = path.relative_to(root).with_suffix("").as_posix()
        if not text:
            raise PolicyFileError(f"{name}.sql is empty")
        queries[name] = text
    if not queries:
        raise PolicyFileError(f"no .sql files in {root}")
    return queries
