from pathlib import Path

import pytest

from querygate import Refused, Rule, check
from querygate.policy_file import PolicyFileError, for_role, load, parse, who_can_run

DOCUMENT = """
dialect = "postgres"
max_rows = 500
deny_columns = ["ssn"]

[roles.analyst]
allow = ["marts.*"]

[roles.support]
allow = ["marts.orders", "marts.customers"]
deny_columns = ["customers.email"]
max_rows = 50
dialect = "duckdb"
"""


def test_roles_take_the_defaults_and_may_replace_rows_and_dialect() -> None:
    roles = parse(DOCUMENT)
    assert sorted(roles) == ["analyst", "support"]
    analyst, support = roles["analyst"], roles["support"]
    assert (analyst.allow, analyst.max_rows, analyst.dialect) == (
        frozenset({"marts.*"}),
        500,
        "postgres",
    )
    assert (support.max_rows, support.dialect) == (50, "duckdb")
    assert support.allow == frozenset({"marts.orders", "marts.customers"})


def test_a_role_adds_denied_columns_and_cannot_remove_a_shared_one() -> None:
    roles = parse(DOCUMENT)
    assert roles["analyst"].deny_columns == frozenset({"ssn"})
    assert roles["support"].deny_columns == frozenset({"ssn", "customers.email"})
    widened = parse(DOCUMENT + '\n[roles.admin]\nallow = ["*.*"]\ndeny_columns = []\n')
    assert widened["admin"].deny_columns == frozenset({"ssn"})


def test_the_loaded_policies_decide_real_queries() -> None:
    roles = parse(DOCUMENT)
    assert check("select id from marts.cases", roles["analyst"]).sql.endswith("LIMIT 500")
    with pytest.raises(Refused) as refused:
        check("select id from marts.cases", roles["support"])
    assert refused.value.rule is Rule.TABLE
    with pytest.raises(Refused) as refused:
        check("select email from marts.customers", roles["support"])
    assert refused.value.rule is Rule.COLUMN
    with pytest.raises(Refused):
        check("select ssn from marts.customers", roles["analyst"])


def test_a_role_must_name_its_own_tables() -> None:
    with pytest.raises(PolicyFileError, match=r"roles\.intern has no allow list"):
        parse("[roles.intern]\nmax_rows = 10\n")
    with pytest.raises(PolicyFileError, match=r"roles\.intern\.allow is empty"):
        parse("[roles.intern]\nallow = []\n")
    with pytest.raises(PolicyFileError, match="defines no roles"):
        parse("max_rows = 10\n")


def test_unknown_keys_are_errors_so_a_typo_cannot_weaken_a_policy() -> None:
    with pytest.raises(PolicyFileError, match=r"unknown key in roles\.a: deny_colums"):
        parse('[roles.a]\nallow = ["m.*"]\ndeny_colums = ["ssn"]\n')
    with pytest.raises(PolicyFileError, match="unknown key at the top level: allow"):
        parse('allow = ["m.*"]\n[roles.a]\nallow = ["m.*"]\n')


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('[roles.a]\nallow = "marts.*"\n', r"roles\.a\.allow must be a list"),
        ('[roles.a]\nallow = ["m.*", ""]\n', r"roles\.a\.allow must be a list"),
        ('[roles.a]\nallow = ["m.*"]\nmax_rows = 0\n', r"roles\.a\.max_rows must be a positive"),
        ('[roles.a]\nallow = ["m.*"]\nmax_rows = true\n', r"roles\.a\.max_rows must be a positive"),
        ('max_rows = "many"\n[roles.a]\nallow = ["m.*"]\n', "max_rows must be a positive"),
        ('dialect = 3\n[roles.a]\nallow = ["m.*"]\n', "dialect must be the name"),
        ('roles = "all"\n', "defines no roles"),
        ("[roles\n", "not valid TOML"),
    ],
)
def test_malformed_values_are_refused(text: str, message: str) -> None:
    with pytest.raises(PolicyFileError, match=message):
        parse(text)


def test_loading_from_disk_and_asking_for_one_role(tmp_path: Path) -> None:
    path = tmp_path / "policy.toml"
    path.write_text(DOCUMENT, encoding="utf-8")
    assert load(path) == parse(DOCUMENT)
    assert for_role(path, "support").max_rows == 50
    with pytest.raises(
        PolicyFileError, match=r"no role 'admin' in .*; it defines analyst, support"
    ):
        for_role(path, "admin")
    with pytest.raises(PolicyFileError, match="cannot read"):
        load(tmp_path / "missing.toml")


def test_the_access_table_shows_what_each_role_ends_up_with() -> None:
    from querygate.policy_file import describe

    text = describe(parse(DOCUMENT))
    assert text.splitlines() == [
        "| Role | May read | Never returns | Row limit | Dialect |",
        "|---|---|---|---|---|",
        "| analyst | `marts.*` | `ssn` | 500 | postgres |",
        "| support | `marts.customers`, `marts.orders` | `customers.email`, `ssn` | 50 | duckdb |",
    ]


def test_the_access_table_is_stable_and_reflects_a_changed_default() -> None:
    from querygate.policy_file import describe

    reordered = DOCUMENT.replace(
        'allow = ["marts.orders", "marts.customers"]', 'allow = ["marts.customers", "marts.orders"]'
    )
    assert describe(parse(reordered)) == describe(parse(DOCUMENT))
    looser = describe(parse(DOCUMENT.replace('deny_columns = ["ssn"]', "deny_columns = []")))
    assert "| analyst | `marts.*` | nothing | 500 | postgres |" in looser
    assert "`customers.email` | 50" in looser  # the role's own rule is still there
    big = describe(parse(DOCUMENT.replace("max_rows = 500", "max_rows = 250000")))
    assert "| 250,000 |" in big
    with pytest.raises(PolicyFileError, match="no roles to describe"):
        describe({})


def test_changes_label_every_difference_as_wider_or_narrower() -> None:
    from querygate.policy_file import changes

    before = parse(DOCUMENT)
    assert changes(before, parse(DOCUMENT)) == []
    edited = (
        DOCUMENT.replace(
            'allow = ["marts.orders", "marts.customers"]',
            'allow = ["marts.orders", "marts.payments"]',
        )
        .replace("max_rows = 50\n", "max_rows = 5000\n")
        .replace('deny_columns = ["customers.email"]', 'deny_columns = ["customers.phone"]')
    )
    assert changes(before, parse(edited)) == [
        "wider: support may now read marts.payments",
        "wider: support may now be returned customers.email",
        "wider: support row limit 50 to 5,000",
        "narrower: support may no longer read marts.customers",
        "narrower: support is no longer returned customers.phone",
    ]


def test_a_changed_default_shows_up_under_every_role_it_touches() -> None:
    from querygate.policy_file import changes

    loosened = DOCUMENT.replace('deny_columns = ["ssn"]', "deny_columns = []").replace(
        "max_rows = 500\n", "max_rows = 100\n"
    )
    assert changes(parse(DOCUMENT), parse(loosened)) == [
        "wider: analyst may now be returned ssn",
        "narrower: analyst row limit 500 to 100",
        "wider: support may now be returned ssn",  # its own row limit of 50 is untouched
    ]


def test_new_and_removed_roles_and_a_changed_dialect() -> None:
    from querygate.policy_file import changes

    grown = DOCUMENT + '\n[roles.finance]\nallow = ["marts.payments", "marts.orders"]\n'
    assert changes(parse(DOCUMENT), parse(grown)) == [
        "wider: role finance is new and may read marts.orders, marts.payments"
    ]
    assert changes(parse(grown), parse(DOCUMENT)) == ["narrower: role finance is removed"]
    moved = DOCUMENT.replace('dialect = "postgres"', 'dialect = "snowflake"')
    assert changes(parse(DOCUMENT), parse(moved)) == [
        "changed: analyst dialect postgres to snowflake"
    ]


def test_who_can_run_a_query_and_why_the_others_cannot() -> None:
    from querygate.policy_file import who_can_run

    roles = parse(DOCUMENT)
    orders = who_can_run("select id from marts.orders", roles)
    assert orders == {"analyst": "allowed", "support": "allowed"}
    cases = who_can_run("select id from marts.cases", roles)
    assert cases["analyst"] == "allowed"
    assert cases["support"].startswith("refused (table): ")
    email = who_can_run("select email from marts.customers", roles)
    assert email["analyst"] == "allowed" and email["support"].startswith("refused (column): ")
    ssn = who_can_run("select ssn from marts.customers", roles)
    assert all(answer.startswith("refused (column): ") for answer in ssn.values())
    broken = who_can_run("delete from marts.orders", roles)
    assert all(answer.startswith("refused (") for answer in broken.values())
    assert who_can_run("select 1", {}) == {}


def test_the_access_matrix_marks_each_query_for_each_role() -> None:
    from querygate.policy_file import access_matrix

    roles = parse(DOCUMENT)
    table = access_matrix(
        {
            "orders tile": "select id from marts.orders",
            "case report": "select id from marts.cases",
            "email list": "select email from marts.customers",
        },
        roles,
    )
    assert table.splitlines() == [
        "| Query | analyst | support |",
        "|---|---|---|",
        "| case report | yes | no (table) |",
        "| email list | yes | no (column) |",
        "| orders tile | yes | yes |",
    ]


def test_the_access_matrix_needs_queries_and_roles() -> None:
    from querygate.policy_file import access_matrix

    with pytest.raises(PolicyFileError, match="no queries"):
        access_matrix({}, parse(DOCUMENT))
    with pytest.raises(PolicyFileError, match="no roles"):
        access_matrix({"q": "select 1"}, {})


def test_access_changes_lists_only_the_cells_a_policy_edit_moves() -> None:
    from querygate.policy_file import access_changes

    before = parse(DOCUMENT)
    queries = {
        "orders tile": "select id from marts.orders",
        "case report": "select id from marts.cases",
    }
    assert access_changes(queries, before, before) == []
    without_support = {role: p for role, p in before.items() if role != "support"}
    assert access_changes(queries, before, without_support) == [
        "case report: support no such role",
        "orders tile: support loses it, no such role",
    ]
    refused = who_can_run(queries["case report"], before)["support"]
    assert access_changes(queries, without_support, before) == [
        f"case report: support added, {refused}",
        "orders tile: support can now run it",
    ]


def test_saved_queries_load_from_a_folder_of_sql_files(tmp_path: Path) -> None:
    from querygate.policy_file import access_matrix, load_queries

    (tmp_path / "finance").mkdir()
    (tmp_path / "orders tile.sql").write_text("select id from marts.orders\n")
    (tmp_path / "finance" / "cases.sql").write_text("select id from marts.cases")
    (tmp_path / "notes.txt").write_text("not a query")
    queries = load_queries(tmp_path)
    assert queries == {
        "finance/cases": "select id from marts.cases",
        "orders tile": "select id from marts.orders",
    }
    assert "| finance/cases | yes | no (table) |" in access_matrix(queries, parse(DOCUMENT))
    (tmp_path / "blank.sql").write_text("  \n")
    with pytest.raises(PolicyFileError, match=r"blank\.sql is empty"):
        load_queries(tmp_path)
    with pytest.raises(PolicyFileError, match="not a folder"):
        load_queries(tmp_path / "missing")
    (tmp_path / "empty").mkdir()
    with pytest.raises(PolicyFileError, match=r"no \.sql files"):
        load_queries(tmp_path / "empty")


def test_the_policy_review_example_lists_both_changes(capsys: pytest.CaptureFixture[str]) -> None:
    import runpy

    script = Path(__file__).parents[1] / "examples" / "policy-review" / "review.py"
    runpy.run_path(str(script), run_name="__main__")
    assert capsys.readouterr().out.splitlines() == [
        "customer_emails: analyst loses it, refused (column): column email may not be read",
        "open_cases: support can now run it",
    ]


def test_the_access_csv_has_one_row_per_query_and_role() -> None:
    import csv
    import io

    from querygate.policy_file import access_csv

    text = access_csv(
        {"orders tile": "select id from marts.orders", "case report": "select id from marts.cases"},
        parse(DOCUMENT),
    )
    rows = list(csv.DictReader(io.StringIO(text)))
    assert [(r["query"], r["role"], r["allowed"]) for r in rows] == [
        ("case report", "analyst", "true"),
        ("case report", "support", "false"),
        ("orders tile", "analyst", "true"),
        ("orders tile", "support", "true"),
    ]
    assert rows[1]["reason"].startswith("refused (table)") and rows[0]["reason"] == ""
    with pytest.raises(PolicyFileError, match="no queries"):
        access_csv({}, parse(DOCUMENT))


FILTERED = """
[row_filters]
"marts.cases" = "deleted = false"

[roles.analyst]
allow = ["marts.*"]

[roles.east]
allow = ["marts.*"]
row_filters = { "marts.cases" = "region = 'east'", "marts.teams" = "active" }
"""


def test_row_filters_default_and_role_combine_with_and() -> None:
    policies = parse(FILTERED)
    assert dict(policies["analyst"].row_filters) == {"marts.cases": "deleted = false"}
    east = dict(policies["east"].row_filters)
    assert east["marts.cases"] == "(deleted = false) AND (region = 'east')"
    assert east["marts.teams"] == "active"


def test_row_filters_reach_the_query() -> None:
    from querygate import check

    sql = check("select id from marts.cases", parse(FILTERED)["east"]).sql
    assert "WHERE (deleted = FALSE) AND (region = 'east')" in sql


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('[roles.a]\nallow = ["m.*"]\nrow_filters = ["x"]\n', "must map table names"),
        ('[roles.a]\nallow = ["m.*"]\nrow_filters = { "cases" = "x = 1" }\n', "qualified"),
        ('[roles.a]\nallow = ["m.*"]\nrow_filters = { "m.t" = "x = = 1" }\n', "does not parse"),
    ],
)
def test_bad_row_filters(text: str, message: str) -> None:
    with pytest.raises(PolicyFileError, match=message):
        parse(text)


def test_describe_lists_row_filters_only_when_there_are_some() -> None:
    from querygate.policy_file import describe

    assert "Rows must match" not in describe(parse(DOCUMENT))
    text = describe(parse(FILTERED))
    assert "| east | `marts.cases` | `(deleted = false) AND (region = 'east')` |" in text


def test_changes_report_row_filters() -> None:
    from querygate.policy_file import changes

    before = parse(FILTERED)
    lifted = parse(FILTERED.replace('"marts.teams" = "active"', '"marts.x" = "y"'))
    lines = changes(before, lifted)
    assert "wider: east rows of marts.teams are no longer filtered" in lines
    assert "narrower: east rows of marts.x must now match y" in lines
    edited = parse(FILTERED.replace("region = 'east'", "region = 'west'"))
    assert any(
        line.startswith("changed: east row filter on marts.cases")
        for line in changes(before, edited)
    )
