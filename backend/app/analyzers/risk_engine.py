"""Loads the YAML rules and evaluates them against collector facts.

Conditions use three-valued logic: a missing or `None` fact is *unknown*, and unknown
stays unknown through `not`. A rule fires only when its condition is definitely true.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.models.enums import Confidence, Severity

RULES_DIR = Path(__file__).resolve().parents[1] / "rules"
Facts = Mapping[str, Any]


class Op(StrEnum):
    EQ = "eq"
    NE = "ne"
    IN = "in"
    NOT_IN = "not_in"
    EXISTS = "exists"
    NOT_EXISTS = "not_exists"
    GT = "gt"
    LT = "lt"
    GTE = "gte"
    LTE = "lte"
    CONTAINS = "contains"


_ORDERING = {Op.GT, Op.LT, Op.GTE, Op.LTE}
_PRESENCE = {Op.EXISTS, Op.NOT_EXISTS}


class Condition(BaseModel):
    """Exactly one of `all`, `any`, `not`, or a `field`/`op`/`value` leaf."""

    model_config = ConfigDict(extra="forbid")

    all: list["Condition"] | None = Field(default=None, min_length=1)
    any: list["Condition"] | None = Field(default=None, min_length=1)
    not_: "Condition | None" = Field(default=None, alias="not")
    field: str | None = None
    op: Op | None = None
    value: Any = None

    @model_validator(mode="after")
    def _check_shape(self) -> Self:
        kinds = [self.all, self.any, self.not_, self.field]
        if sum(kind is not None for kind in kinds) != 1:
            raise ValueError("a condition needs exactly one of all, any, not, field")
        if self.field is None:
            if self.op is not None or "value" in self.model_fields_set:
                raise ValueError("op and value are only allowed next to field")
            return self
        if self.op is None:
            raise ValueError(f"{self.field}: op is required")
        if self.op in _PRESENCE:
            if "value" in self.model_fields_set:
                raise ValueError(f"{self.field}: {self.op} takes no value")
        elif self.value is None:
            raise ValueError(f"{self.field}: {self.op} needs a value")
        if self.op in {Op.IN, Op.NOT_IN} and not isinstance(self.value, list):
            raise ValueError(f"{self.field}: {self.op} needs a list")
        if self.op in _ORDERING and not _is_number(self.value):
            raise ValueError(f"{self.field}: {self.op} needs a number")
        return self

    def evaluate(self, facts: Facts) -> bool | None:
        if self.all is not None:
            results = [child.evaluate(facts) for child in self.all]
            if False in results:
                return False
            return None if None in results else True
        if self.any is not None:
            results = [child.evaluate(facts) for child in self.any]
            if True in results:
                return True
            return None if None in results else False
        if self.not_ is not None:
            result = self.not_.evaluate(facts)
            return None if result is None else not result
        assert self.field is not None and self.op is not None
        return _compare(lookup(facts, self.field), self.op, self.value)

    def fields(self) -> list[str]:
        if self.field is not None:
            return [self.field]
        children = self.all or self.any or ([self.not_] if self.not_ else [])
        return list(dict.fromkeys(name for child in children for name in child.fields()))


def lookup(facts: Facts, path: str) -> Any:
    current: Any = facts
    for part in path.split("."):
        if not isinstance(current, Mapping):
            return None
        current = current.get(part)
    return current


def _is_number(value: object) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _compare(actual: Any, op: Op, expected: Any) -> bool | None:
    if op is Op.EXISTS:
        return actual is not None
    if op is Op.NOT_EXISTS:
        return actual is None
    if actual is None:
        return None
    if op in _ORDERING:
        if not _is_number(actual):
            return None
        if op is Op.GT:
            return bool(actual > expected)
        if op is Op.LT:
            return bool(actual < expected)
        if op is Op.GTE:
            return bool(actual >= expected)
        return bool(actual <= expected)
    if op is Op.EQ:
        return bool(actual == expected)
    if op is Op.NE:
        return bool(actual != expected)
    if op is Op.IN:
        return actual in expected
    if op is Op.NOT_IN:
        return actual not in expected
    return expected in actual if isinstance(actual, str | list) else None


class AffectedList(BaseModel):
    """A fact listing the affected hosts: strings, or objects naming them (see ENTRY_KEYS)."""

    model_config = ConfigDict(extra="forbid")

    field: str = Field(min_length=1)


# Keys of a listed object that name an asset; other keys (e.g. `hosts` of an IP) are details.
ENTRY_KEYS = ("host", "name", "ip", "zone")
# Evidence key holding the ids of the affected assets, written when a finding is stored.
AFFECTED_KEY = "affected_asset_ids"
# `subject`: the finding is about the scanned domain itself.
Affects = Literal["subject"] | AffectedList


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[A-Z]+-\d{3}$")
    category: str
    title_tr: str = Field(min_length=1)
    title_en: str = Field(min_length=1)
    severity: Severity
    confidence: Confidence
    # Required: the graph places each finding on the assets it affects.
    affects: Affects
    condition: Condition
    # Extra facts to attach as evidence; the facts used by the condition are always included.
    evidence: list[str] = Field(default_factory=list)
    why_it_matters_tr: str = Field(min_length=1)
    why_it_matters_en: str = Field(min_length=1)
    remediation_tr: str = Field(min_length=1)
    remediation_en: str = Field(min_length=1)
    references: list[str] = Field(default_factory=list)
    deprecated: bool = False

    @model_validator(mode="after")
    def _affects_is_evidence(self) -> Self:
        listed = [*self.condition.fields(), *self.evidence]
        if isinstance(self.affects, AffectedList) and self.affects.field not in listed:
            raise ValueError(f"{self.id}: affects.field must be part of the evidence")
        return self


@dataclass(frozen=True)
class Match:
    rule: Rule
    evidence: dict[str, Any]
    # Values of the affected assets; empty when the finding is about the scanned domain.
    affected: tuple[str, ...] = ()


def affected_values(rule: Rule, facts: Facts) -> tuple[str, ...]:
    if not isinstance(rule.affects, AffectedList):
        return ()
    entries = lookup(facts, rule.affects.field)
    values: dict[str, None] = {}
    for entry in entries if isinstance(entries, list) else []:
        if isinstance(entry, str):
            values[entry] = None
        elif isinstance(entry, Mapping):
            for key in ENTRY_KEYS:
                if isinstance(entry.get(key), str):
                    values[entry[key]] = None
    return tuple(values)


def load_rules(directory: Path = RULES_DIR) -> tuple[Rule, ...]:
    rules: list[Rule] = []
    for path in sorted(directory.glob("*.yaml")):
        entries = yaml.safe_load(path.read_text(encoding="utf-8")) or []
        rules.extend(Rule.model_validate(entry) for entry in entries)
    ids = [rule.id for rule in rules]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        raise ValueError(f"duplicate rule ids: {', '.join(duplicates)}")
    return tuple(rules)


@lru_cache
def default_rules() -> tuple[Rule, ...]:
    return load_rules()


def evaluate(facts: Facts, rules: tuple[Rule, ...] | None = None) -> list[Match]:
    matches: list[Match] = []
    for rule in default_rules() if rules is None else rules:
        if rule.deprecated or rule.condition.evaluate(facts) is not True:
            continue
        names = dict.fromkeys([*rule.condition.fields(), *rule.evidence])
        evidence = {name: lookup(facts, name) for name in names}
        matches.append(Match(rule, evidence, affected_values(rule, facts)))
    return matches
