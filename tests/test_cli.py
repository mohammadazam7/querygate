import io
import json
from pathlib import Path

import pytest

from querygate.cli import main
from querygate.gate import RULE_DESCRIPTIONS, Rule

ALLOW = ["--allow", "marts.*"]


def test_an_allowed_query_is_printed_with_its_limit(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["select id from marts.cases", *ALLOW, "--max-rows", "50"]) == 0
    assert capsys.readouterr().out == "SELECT id FROM marts.cases LIMIT 50\n"


def test_a_refused_query_exits_1_with_the_rule_on_stderr(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["delete from marts.cases", *ALLOW]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("refused [read-only]: ")


def test_json_output_is_one_object_either_way(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["select id from marts.cases", *ALLOW, "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "allowed": True,
        "sql": "SELECT id FROM marts.cases LIMIT 1000",
        "tables": ["marts.cases"],
        "limit_added": True,
    }
    assert main(["select email from marts.users", *ALLOW, "--deny-column", "email", "--json"]) == 1
    verdict = json.loads(capsys.readouterr().out)
    assert verdict["allowed"] is False and verdict["rule"] == "column"


def test_the_query_can_come_from_standard_input(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("select 1 from marts.a"))
    assert main(["-", *ALLOW, "--dialect", "postgres"]) == 0
    assert "FROM marts.a" in capsys.readouterr().out


def test_a_bad_policy_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["select 1", *ALLOW, "--max-rows", "0"]) == 2
    assert "positive" in capsys.readouterr().err


def test_rules_lists_every_rule_without_other_arguments(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["--rules"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == len(Rule)
    for rule, line in zip(Rule, lines, strict=True):
        assert line.split()[0] == rule.value
        assert line.endswith(RULE_DESCRIPTIONS[rule])


def test_a_query_still_requires_allow(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["select 1"])
    assert exit_info.value.code == 2


@pytest.mark.parametrize("flag", ["--file", "-f"])
def test_the_query_can_come_from_a_utf8_file(
    flag: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "report.sql"
    report.write_text("select id from marts.cases", encoding="utf-8")
    assert main([flag, str(report), *ALLOW]) == 0
    assert capsys.readouterr().out == "SELECT id FROM marts.cases LIMIT 1000\n"


def test_a_file_keeps_non_ascii_text_intact(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "report.sql"
    report.write_text("select '区域' as 标签 from marts.cases", encoding="utf-8")
    assert main(["--file", str(report), *ALLOW]) == 0
    assert capsys.readouterr().out == "SELECT '区域' AS 标签 FROM marts.cases LIMIT 1000\n"


def test_a_refused_query_from_a_file_exits_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "report.sql"
    report.write_text("delete from marts.cases\n", encoding="utf-8")
    assert main(["--file", str(report), *ALLOW]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("refused [read-only]: ")


def test_a_missing_file_exits_2_with_a_one_line_message(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "missing.sql"
    assert main(["--file", str(missing), *ALLOW]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith(f"querygate: cannot read {missing}: ")
    assert len(captured.err.splitlines()) == 1


def test_an_unreadable_file_exits_2_with_a_one_line_message(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--file", str(tmp_path), *ALLOW]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith(f"querygate: cannot read {tmp_path}: ")
    assert len(captured.err.splitlines()) == 1


def test_a_file_that_is_not_utf8_exits_2_with_a_one_line_message(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "latin1.sql"
    report.write_bytes(b"select '\xe9' from marts.cases")
    assert main(["--file", str(report), *ALLOW]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith(f"querygate: cannot read {report}: ")
    assert "UTF-8" in captured.err
    assert len(captured.err.splitlines()) == 1


def test_a_utf8_file_may_start_with_a_byte_order_mark(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "report.sql"
    report.write_bytes(b"\xef\xbb\xbfselect id from marts.cases")
    assert main(["--file", str(report), *ALLOW]) == 0
    assert capsys.readouterr().out == "SELECT id FROM marts.cases LIMIT 1000\n"


def test_a_file_path_may_contain_spaces(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    report = tmp_path / "daily reports" / "case report.sql"
    report.parent.mkdir()
    report.write_text("select id from marts.cases", encoding="utf-8")
    assert main(["--file", str(report), *ALLOW]) == 0
    assert capsys.readouterr().out == "SELECT id FROM marts.cases LIMIT 1000\n"


def test_an_empty_file_is_refused_like_an_empty_query(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "empty.sql"
    report.write_bytes(b"")
    assert main(["--file", str(report), *ALLOW]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "refused [single-statement]: expected exactly one statement, got 0\n"


@pytest.mark.parametrize("sql", ["select 1 from marts.cases", "-"])
def test_a_query_argument_and_a_file_together_exit_2(
    sql: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "report.sql"
    report.write_text("select 1 from marts.cases", encoding="utf-8")
    with pytest.raises(SystemExit) as exit_info:
        main([sql, "--file", str(report), *ALLOW])
    assert exit_info.value.code == 2
    assert "use either a query argument or --file, not both" in capsys.readouterr().err


def test_a_file_before_a_query_argument_is_also_rejected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "report.sql"
    report.write_text("select 1 from marts.cases", encoding="utf-8")
    with pytest.raises(SystemExit) as exit_info:
        main(["-f", str(report), "select 1 from marts.cases", *ALLOW])
    assert exit_info.value.code == 2
    assert "use either a query argument or --file, not both" in capsys.readouterr().err


def test_a_query_argument_or_a_file_is_required(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main([*ALLOW])
    assert exit_info.value.code == 2
    assert "--file" in capsys.readouterr().err
