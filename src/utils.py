import json
import ast
from typing import Any


def load_session(blob: bytes):
    """Safely load session data serialized as JSON. Reject non-JSON input."""
    try:
        return json.loads(blob.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        raise ValueError("invalid session blob") from e


def compute(expr: str) -> Any:
    """Compute a value from a user-supplied expression using ast.literal_eval.
    Only literal Python expressions (numbers, strings, tuples, lists, dicts, booleans, None)
    are allowed. This avoids executing arbitrary code.
    """
    try:
        return ast.literal_eval(expr)
    except (ValueError, SyntaxError) as e:
        raise ValueError("invalid expression") from e
