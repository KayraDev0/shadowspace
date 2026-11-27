from pathlib import Path

import pytest
from pydantic import ValidationError

from app.analyzers.risk_engine import Condition, default_rules, load_rules


def condition(data: object) -> Condition:
    return Condition.model_validate(data)


UNKNOWN = {"field": "missing", "op": "eq", "value": 1}
TRUE = {"field": "x", "op": "eq", "value": 1}
FALSE = {"field": "x", "op": "eq", "value": 2}


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        ({"all": [TRUE, UNKNOWN]}, None),
        ({"all": [FALSE, UNKNOWN]}, False),
        ({"any": [TRUE, UNKNOWN]}, True),
        ({"any": [FALSE, UNKNOWN]}, None),
        ({"not": UNKNOWN}, None),
        ({"not": FALSE}, True),
        ({"field": "x", "op": "ne", "value": 2}, True),
        ({"field": "x", "op": "in", "value": [1, 2]}, True),
        ({"field": "x", "op": "not_in", "value": [1, 2]}, False),
        ({"field": "x", "op": "exists"}, True),
        ({"field": "missing", "op": "not_exists"}, True),
        ({"field": "x", "op": "gte", "value": 1}, True),
        ({"field": "x", "op": "lt", "value": 1}, False),
        ({"field": "tags", "op": "contains", "value": "a"}, True),
        ({"field": "x", "op": "contains", "value": "a"}, None),
        ({"field": "tags", "op": "gt", "value": 1}, None),
    ],
)
def test_operators(data: object, expected: bool | None) -> None:
    assert condition(data).evaluate({"x": 1, "tags": ["a"]}) is expected


@pytest.mark.parametrize(
    "data",
    [
        {},
        {"all": []},
        {"all": [TRUE], "any": [TRUE]},
        {"field": "x"},
        {"field": "x", "op": "matches", "value": 1},
        {"field": "x", "op": "eq"},
        {"field": "x", "op": "eq", "value": None},
        {"field": "x", "op": "exists", "value": 1},
        {"field": "x", "op": "in", "value": 1},
        {"field": "x", "op": "gt", "value": "10"},
        "x == 1",
    ],
)
def test_malformed_conditions_are_rejected(data: object) -> None:
    with pytest.raises(ValidationError):
        condition(data)


def test_shipped_rules_are_complete_and_unique() -> None:
    rules = default_rules()
    assert len(rules) == 47
    for rule in rules:
        assert rule.id.startswith(rule.category.upper())


def test_duplicate_ids_are_rejected(tmp_path: Path) -> None:
    source = (Path(__file__).parents[2] / "app/rules/dns.yaml").read_text()
    (tmp_path / "a.yaml").write_text(source)
    (tmp_path / "b.yaml").write_text(source)
    with pytest.raises(ValueError, match="duplicate"):
        load_rules(tmp_path)
