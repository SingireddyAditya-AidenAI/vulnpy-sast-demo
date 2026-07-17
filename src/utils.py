import json
import ast
from typing import Any


def load_session(blob: bytes) -> Any:
    """Safely load session data from a JSON blob instead of pickle.

    Pickle can execute arbitrary code when deserializing untrusted input.
    Expect a JSON-serializable structure (dict/list) instead.
    """
    try:
        return json.loads(blob.decode())
    except Exception as e:
        # Surface a clear error to the caller instead of deserializing
        # arbitrary objects.
        raise ValueError("invalid session data") from e


def compute(expr: str) -> Any:
    """Evaluate simple Python literals or data structures safely.

    Use ast.literal_eval which only evaluates literals (numbers, strings,
    tuples, lists, dicts, booleans, None) and cannot run arbitrary code.
    """
    try:
        return ast.literal_eval(expr)
    except Exception as e:
        raise ValueError("invalid expression") from e
