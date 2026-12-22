"""``querygate``: check one query from the command line or from another program.

Exit status 0 means the query may run and the safe version is on standard output;
1 means it was refused and the reason is on standard error; 2 means bad arguments.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from querygate import __version__
from querygate.gate import RULE_DESCRIPTIONS, Policy, Refused, Rule, check


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="querygate", description=__doc__.splitlines()[0])
    p.add_argument("sql", nargs="?", help="the query to check, or - to read it from standard input")
    p.add_argument(
        "-f",
        "--file",
        metavar="PATH",
        help="read the query from a UTF-8 file instead of the sql argument",
    )
    p.add_argument(
        "--allow",
        action="append",
        metavar="PATTERN",
        help="table pattern the query may read, such as 'marts.*'; repeatable",
    )
    p.add_argument(
        "--deny-column",
        action="append",
        default=[],
        metavar="COLUMN",
        help="column that may never be read, bare or as table.column; repeatable",
    )
    p.add_argument("--max-rows", type=int, default=1000, help="row limit to enforce")
    p.add_argument("--dialect", default="duckdb", help="SQL dialect of the target database")
    p.add_argument("--json", action="store_true", help="print the verdict as one JSON object")
    p.add_argument("--rules", action="store_true", help="list each rule and what it refuses")
    p.add_argument("--version", action="version", version=f"querygate {__version__}")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.rules:
        width = max(len(rule.value) for rule in Rule)
        for rule in Rule:
            print(f"{rule.value:<{width}}  {RULE_DESCRIPTIONS[rule]}")
        return 0
    if args.sql is not None and args.file is not None:
        parser.error("use either a query argument or --file, not both")
    if args.sql is None and args.file is None:
        parser.error("the following arguments are required: sql or --file")
    if not args.allow:
        parser.error("the following arguments are required: --allow")
    if args.file is not None:
        try:
            sql = Path(args.file).read_text(encoding="utf-8-sig")
        except OSError as err:
            reason = err.strerror or str(err)
            print(f"querygate: cannot read {args.file}: {reason}", file=sys.stderr)
            return 2
        except UnicodeDecodeError as err:
            print(
                f"querygate: cannot read {args.file}: invalid UTF-8 at byte {err.start}",
                file=sys.stderr,
            )
            return 2
    else:
        sql = sys.stdin.read() if args.sql == "-" else args.sql
    try:
        policy = Policy.of(
            args.allow,
            deny_columns=args.deny_column,
            max_rows=args.max_rows,
            dialect=args.dialect,
        )
    except ValueError as err:
        print(f"querygate: {err}", file=sys.stderr)
        return 2
    try:
        checked = check(sql, policy)
    except Refused as err:
        if args.json:
            print(json.dumps({"allowed": False, "rule": err.rule.value, "reason": str(err)}))
        else:
            print(f"refused [{err.rule.value}]: {err}", file=sys.stderr)
        return 1
    if args.json:
        verdict = {
            "allowed": True,
            "sql": checked.sql,
            "tables": list(checked.tables),
            "limit_added": checked.limit_added,
        }
        print(json.dumps(verdict))
    else:
        print(checked.sql)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
