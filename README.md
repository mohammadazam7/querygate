# querygate

[![CI](https://github.com/mohammadazam7/querygate/actions/workflows/ci.yml/badge.svg)](https://github.com/mohammadazam7/querygate/actions/workflows/ci.yml)

A SQL firewall for AI agents. Before a model-written query reaches your database,
querygate parses it and refuses it unless it is a single read, on tables you allowed,
away from columns you denied, with a row limit.

```python
from querygate import Policy, Refused, check

policy = Policy.of(["marts.*"], deny_columns=["customers.email"], max_rows=500)

check("select region, count(*) from marts.cases group by 1", policy).sql
# 'SELECT region, COUNT(*) FROM marts.cases GROUP BY 1 LIMIT 500'

check("select * from marts.cases; drop table marts.cases", policy)
# Refused: expected exactly one statement, got 2

check("select email from marts.customers", policy)
# Refused: column email may not be read
```

## Try it in your browser

[![The playground: rules on the left, a query on the right, and the decision stamped below](docs/images/playground.png)](https://mohammadazam7.github.io/querygate/)

[mohammadazam7.github.io/querygate](https://mohammadazam7.github.io/querygate/) runs this
package in the page, on Pyodide, with no server. Edit the allowed tables, the denied
columns or the row limit, paste a query, and see whether it is allowed (and what is sent
to the database instead) or refused (and by which rule). The examples on the page are
checked in CI against the same wheel the page loads, so a label can never promise a
decision the package does not make.

## Why

Giving an agent a database connection means running SQL written by something that can
be wrong, and that can be steered by text it read in your data. Prompts asking it to
behave are not a control. A read-only database role is, and you should use one, but a
role cannot stop a `SELECT` that reads a table the agent has no business with, pulls ten
million rows, calls `pg_read_file`, or sleeps for an hour. querygate is the check in
front of the connection: small, deterministic, and tested query by query.

## What it refuses

| Rule | Refused | Example |
|---|---|---|
| `parse` | Text that is not valid SQL in the target dialect | `selec * from marts.a` |
| `single-statement` | More than one statement | `select 1 from marts.a; drop table marts.a` |
| `read-only` | Writes, DDL, settings, transactions and unknown commands, anywhere in the tree; `SELECT INTO`; `FOR UPDATE` | `with gone as (delete from marts.a returning *) select * from gone` |
| `function` | Functions that read files, call other servers, sleep or change state | `select pg_read_file('/etc/passwd') from marts.a` |
| `table` | Tables outside the allow list, including in joins, subqueries and CTEs | `select * from marts.a where id in (select id from raw.b)` |
| `qualify` | Tables without a schema, so the search path cannot decide what is read | `select * from cases` |
| `source` | Table functions and files used as tables | `select * from read_csv('/etc/passwd')` |
| `column` | Denied columns in any position, and `*` on a table that has one | `select id from marts.customers order by email` |
| `limit` | A `LIMIT` that is not a plain number | `select id from marts.a limit (select 10)` |

A query that passes comes back rewritten in the target dialect with a row limit: added
when missing, cut down when larger than the policy allows, and applied to the whole
result of a `UNION`.

Queries are parsed with [sqlglot](https://github.com/tobymao/sqlglot) in the dialect you
name (`duckdb`, `postgres`, `bigquery`, `snowflake`, `mysql`, `tsql` and others) and
judged on the syntax tree, so comments, casing and spacing do not change the verdict.
Every refusal carries a stable rule name and a message written to be handed back to the
model, which is usually enough for it to fix the query on the next try.

## Policy files

Several agents with different access need their rules somewhere a reviewer can read.
`querygate.policy_file` loads one policy per role from TOML, which Python parses with
no extra dependency:

```toml
dialect = "postgres"
max_rows = 500
deny_columns = ["ssn"]

[roles.analyst]
allow = ["marts.*"]

[roles.support]
allow = ["marts.orders", "marts.customers"]
deny_columns = ["customers.email"]
max_rows = 50
```

```python
from querygate import check
from querygate.policy_file import for_role

checked = check("select id from marts.orders", for_role("policy.toml", "support"))
```

`describe(load("policy.toml"))` writes out what each role ends up with once the defaults
are applied, as a table that can be committed next to the file and diffed in review:

| Role | May read | Never returns | Row limit | Dialect |
|---|---|---|---|---|
| analyst | `marts.*` | `ssn` | 500 | postgres |
| support | `marts.customers`, `marts.orders` | `customers.email`, `ssn` | 50 | postgres |

`changes(load("old.toml"), load("new.toml"))` says what an edit does to each role, one
line per difference, each starting with `wider` or `narrower`:

```text
wider: support may now read marts.payments
wider: support row limit 50 to 5,000
narrower: support may no longer read marts.customers
```

An edit to a shared default is listed under every role it reaches, which is the case a
reviewer reading the file's own diff is most likely to miss.

`who_can_run(sql, load("policy.toml"))` answers the reviewer's other question, which
roles a given query (a saved report, a dashboard tile) would work for:

```python
{"analyst": "allowed", "support": "refused (table): ..."}
```

`access_matrix({"orders tile": sql1, "case report": sql2}, roles)` runs that check over
every saved query at once and returns a Markdown table, one row per query and one column
per role. Run it before and after a policy edit and diff the two: a report that stops
working for a role is one changed cell. `access_changes(queries, before, after)` does the
diff itself and returns one line per changed cell, such as
`orders tile: support can now run it`; an empty list means the edit changes nothing for
those queries. `load_queries("reports/")` reads the saved queries from a folder of
`.sql` files, one query per file, named by its path without the suffix
(`finance/margin`), sub-folders included.
`examples/policy-review/review.py` puts these together on three saved reports and a
policy edit that gives support the cases table and takes customer emails away from
analysts; it prints exactly those two changes.
`access_csv(queries, roles)` gives the same check as CSV in long form, one row per
query and role with `allowed` and the refusal `reason`, for a spreadsheet or a data
catalogue.

```text
| Query | analyst | support |
|---|---|---|
| case report | yes | no (table) |
| orders tile | yes | yes |
```

Three rules keep a file from being weaker than it looks. A role must name its own
`allow` list, so nothing is readable by omission. A role's `deny_columns` are added to
the shared ones and cannot remove one. An unknown key is an error, so a misspelt
`deny_colums` cannot be silently ignored. Asking for a role the file does not define
is an error too, and never falls back to another role.

## Install

```bash
pip install git+https://github.com/mohammadazam7/querygate
```

Not on PyPI yet. Python 3.11 or newer; the only dependency is sqlglot.

## Command line

```bash
$ querygate "select name, email from marts.customers" --allow 'marts.*' --deny-column customers.email
refused [column]: column email may not be read

$ echo "select region, count(*) from marts.cases group by 1" | querygate - --allow 'marts.*' --dialect bigquery
SELECT region, count(*) FROM marts.cases GROUP BY 1 LIMIT 1000

$ querygate "select id from marts.cases" --allow 'marts.*' --json
{"allowed": true, "sql": "SELECT id FROM marts.cases LIMIT 1000", "tables": ["marts.cases"], "limit_added": true}
```

Use `--file PATH` (or `-f PATH`) to read the query from a UTF-8 file; it cannot be
combined with a query argument.

Exit status is 0 when the query may run, 1 when it was refused, 2 for bad arguments, so
it drops into a shell pipeline or a tool wrapper in any language.

## In an agent

```python
def run_sql(sql: str) -> str:
    """The tool the model calls."""
    try:
        safe = check(sql, policy)
    except Refused as refusal:
        return f"Query refused ({refusal.rule.value}): {refusal}. Fix it and try again."
    return format_rows(connection.execute(safe.sql).fetchall())
```

## Row filters

A row filter is a condition every read of a table must meet, such as a tenant or a
region. querygate replaces the table with a filtered subquery, so joins, CTEs and both
sides of a UNION all see only the allowed rows:

```python
policy = Policy.of(["marts.*"], row_filters={"marts.cases": "region = 'east'"})
check("SELECT c.id FROM marts.cases c JOIN marts.teams t ON c.team = t.id", policy).sql
# SELECT c.id FROM (SELECT * FROM marts.cases WHERE region = 'east') AS c
#   JOIN marts.teams AS t ON c.team = t.id LIMIT 1000
```

In a policy file, top-level `row_filters` apply to every role and a role can add its
own. When both name the same table they are joined with AND, so a role can narrow a
shared filter but never lift it:

```toml
[row_filters]
"marts.cases" = "deleted = false"

[roles.east_support]
allow = ["marts.*"]
row_filters = { "marts.cases" = "region = 'east'" }
```

`policy_file.describe` lists each role's filters, and a policy diff reports a removed
filter as wider, an added one as narrower, and an edited one as changed.

The subquery keeps the query's alias, or the table name when there is none, so column
references like `c.id` and `cases.id` still work. A reference written with the schema,
such as `marts.cases.id`, does not; use the table name or an alias.

## What it is not

- **Not a replacement for database permissions.** Connect with a read-only role that can
  see only what the agent needs. querygate is the second lock, not the only one.
- **Not a cost limiter.** A row limit bounds what comes back, not what the database scans.
  Use statement timeouts and, on warehouses that bill by bytes, a scan cap.
- **Column rules go by name.** `deny_columns=["customers.email"]` refuses any column
  named `email` in a query that reads `customers`. That is stricter than resolving
  aliases, and it means a view that renames the column needs its own rule.
- **The function block list is a list.** It covers the functions known to read files,
  reach other servers or change state in the supported databases. A database extension
  can add more; pass through a read-only role as well.

If you find a query that gets through and should not, that is a security bug: see
[SECURITY.md](SECURITY.md).

## Status

Version 1.0.0. The gate, policy files with per-role access and row filters, the
command line, the saved-query access checks and the refusal corpus are complete and
tested on Python 3.11 to 3.13 in CI. The public API (`check`, `Policy`, `Checked`,
`Refused`, `Rule` and the `policy_file` functions) follows semantic versioning from here.

Not in 1.0, and possible later:

- Function allow lists per dialect instead of one shared block list
- A PyPI release
- An MCP server. For agents that need warehouse access over MCP today, the separate
  project [warehouse-mcp](https://github.com/mohammadazam7/warehouse-mcp) applies the
  same kind of read-only, column and row checks.

## Development

```bash
python -m venv .venv && source .venv/bin/activate
make install
make check
```

New rules come with tests that contain the exact query. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT
