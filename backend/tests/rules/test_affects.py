"""Every rule says which assets its findings concern, so the graph can place them."""

from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from app.analyzers.risk_engine import (
    AffectedList,
    affected_values,
    default_rules,
    evaluate,
    load_rules,
)
from tests.rules import test_subdomain_rules, test_surface_rules

# Findings about the scanned domain as a whole; every other category lists hosts.
DOMAIN_WIDE = {"domain", "dns", "email"}
RULE = {
    "id": "TEST-001",
    "category": "web",
    "title_tr": "t",
    "title_en": "t",
    "severity": "low",
    "confidence": "high",
    "condition": {"field": "web.x.count", "op": "gt", "value": 0},
    "evidence": ["web.x.names"],
    "why_it_matters_tr": "t",
    "why_it_matters_en": "t",
    "remediation_tr": "t",
    "remediation_en": "t",
}


def write(tmp_path: Path, rule: dict[str, Any]) -> Path:
    (tmp_path / "test.yaml").write_text(yaml.safe_dump([rule]), encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize("rule", default_rules(), ids=lambda r: r.id)
def test_rule_declares_what_it_affects(rule: Any) -> None:
    if rule.category in DOMAIN_WIDE:
        assert rule.affects == "subject"
    else:
        assert isinstance(rule.affects, AffectedList), "host findings must list their hosts"


def test_rule_without_affects_does_not_load(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="affects"):
        load_rules(write(tmp_path, RULE))


def test_affects_must_be_part_of_the_evidence(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="part of the evidence"):
        load_rules(write(tmp_path, {**RULE, "affects": {"field": "web.other.names"}}))


def test_values_come_from_strings_and_naming_keys() -> None:
    listed = AffectedList(field="x.y")
    entries = [
        "a.example.com",
        {"host": "b.example.com", "ip": "192.0.2.1", "hosts": ["ignored.example.com"]},
        {"name": "c.example.com"},
        {"zone": "dev.example.com"},
        {"host": "a.example.com"},
        42,
    ]
    rule = default_rules()[0].model_copy(update={"affects": listed})
    assert affected_values(rule, {"x": {"y": entries}}) == (
        "a.example.com",
        "b.example.com",
        "192.0.2.1",
        "c.example.com",
        "dev.example.com",
    )
    assert affected_values(rule, {"x": {"y": None}}) == ()


def firing_facts() -> dict[str, dict[str, Any]]:
    """For each host rule: facts that fire it with one listed host."""
    cases: dict[str, dict[str, Any]] = {}
    for rule_id, (path, _) in test_surface_rules.CASES.items():
        cases[rule_id] = test_surface_rules.facts(path, 1)
    for rule_id, (path, firing, _) in test_subdomain_rules.CASES.items():
        facts = {"subdomain": test_subdomain_rules.facts(path, firing)}
        section = facts["subdomain"][path.split(".")[0]]
        section["names" if "count" in section else "zones"] = [{"name": "h0.example.com"}]
        cases[rule_id] = facts
    return cases


@pytest.mark.parametrize(
    "rule", [r for r in default_rules() if r.category not in DOMAIN_WIDE], ids=lambda r: r.id
)
def test_host_rule_names_the_affected_host(rule: Any) -> None:
    facts = firing_facts().get(rule.id)
    assert facts is not None, f"{rule.id}: add a firing case to the rule tests"
    matches = [m for m in evaluate(facts) if m.rule.id == rule.id]
    assert [m.affected for m in matches] == [("h0.example.com",)]
