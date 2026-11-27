from typing import Any

from app.analyzers.risk_engine import evaluate


def fired(namespace: str, **sections: Any) -> set[str]:
    return {match.rule.id for match in evaluate({namespace: sections})}
