"""Strict decoding shared by the two offline evidence readers."""

import json
import math


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON key")
    return result


def _finite(number):
    value = float(number)
    require(math.isfinite(value), "non-finite JSON number")
    return value


def decode(raw: bytes) -> dict:
    value = json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_unique,
        parse_float=_finite,
        parse_constant=_finite,
    )
    require(isinstance(value, dict), "expected a JSON object")
    return value
