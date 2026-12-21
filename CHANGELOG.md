# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[semantic versioning](https://semver.org/).

## [Unreleased]

### Added
- `querygate --file PATH` (`-f PATH`) reads the query from a UTF-8 file; a missing or
  unreadable file exits 2 with a one-line message, and a query argument cannot be
  combined with `--file`.

## [1.0.0] - 2026-12-18

First stable release. The public API follows semantic versioning from here.

### Added
- `Policy.row_filters`: a predicate per table that every read must satisfy; the table is
  replaced by a filtered subquery so joins, CTEs and UNION branches all see only the
  allowed rows.
- `row_filters` in policy files, at the top level and per role; a role's filter is
  joined to the default with AND. `describe` lists them and `changes` reports removed
  (wider), added (narrower) and edited (changed) filters.
- `examples/policy-review`: a policy edit reviewed against a folder of saved reports.
- `policy_file.access_csv`: the access check as long-form CSV, one row per query and role.
- `policy_file.load_queries`: saved queries from a folder of `.sql` files, for the access
  matrix and access changes.
- `policy_file.access_changes`: one line per saved query and role that a policy edit
  changes.
- `policy_file.access_matrix`: which roles each saved query works for, as a Markdown
  table that can be diffed before and after a policy edit.
- `policy_file.who_can_run`: for each role, whether a query would be allowed and, if not,
  which check refuses it.
- `policy_file.changes`: what an edit to a policy file does to each role, each line
  labelled wider or narrower.
- `policy_file.describe`: the effective access of every role as a Markdown table.
- `querygate.policy_file`: policies loaded from a TOML file, one per role, with shared
  defaults. Roles must name their own tables, cannot remove a shared denied column,
  and unknown keys are errors.

## [0.1.2] - 2026-11-26

### Added
- A browser playground (`playground/`) that runs the package itself on Pyodide: edit a
  policy and a query and see the decision. Its examples are tested against the wheel
  the page loads.

### Fixed
- `count(*)` was refused as a wildcard read whenever the policy denied a column. It
  counts rows and reveals no column, so it is now allowed; a real `*` and a denied
  column inside `count(*) filter (...)` are still refused.

## [0.1.1] - 2026-11-18

### Added
- `querygate --rules` lists every rule with a one-line description of what it refuses.
  Thanks to @P1LOTRX (#2).

### Security
- SQLite's `readfile`, `writefile`, `edit`, `fsdir` and `load_extension` were allowed
  inside a SELECT; `writefile` writes to the database host's disk. They are now refused.
- Oracle calls into the `UTL_`, `DBMS_` and `OWA_` packages (network, file, job and mail
  access) and the `HTTPURITYPE` family are now refused, including when written with the
  `SYS.` prefix.

## [0.1.0] - 2026-11-16

### Added
- `check`, which parses a query in the target dialect and refuses it unless it is one
  read-only statement on allowed tables, away from denied columns, with a row limit.
- `Policy` with table patterns matched part by part, denied columns and a row limit.
- Refusals with a stable rule name and a message meant to be shown to the model.
- The `querygate` command, with JSON output and exit statuses for use from other tools.
