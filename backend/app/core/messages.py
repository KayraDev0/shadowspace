"""Translatable collector errors and warnings.

A message is `code` or `code|key=value|key=value`. The UI translates the code; the values
are technical details that are shown as they are.
"""

_MAX_VALUE = 200


def message(code: str, **params: object) -> str:
    parts = [code]
    for key, value in params.items():
        text = " ".join(str(value).replace("|", "/").split())[:_MAX_VALUE]
        parts.append(f"{key}={text}")
    return "|".join(parts)
